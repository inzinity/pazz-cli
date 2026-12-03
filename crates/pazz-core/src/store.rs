//! The store seam (docs/spec/plugin-protocol.md §1.2): a store answers what names exist, gives
//! and takes values and metadata. Everything it answers passes `Guarded`, which also decides what
//! an agent may change: a store never learns who is asking.
use crate::{Caller, Meta, Name, check_hosts, clean};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Mutex;
use zeroize::Zeroizing;

#[derive(Deserialize, Default, Clone)]
pub struct Caps {
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub meta: bool,
    /// Keeps earlier versions an agent's change can be undone from: pazz's own git vault only,
    /// never what a helper says about itself
    #[serde(skip)]
    pub history: bool,
    /// Read afresh on every call instead of kept for the request: pazz's own vault, which a sync or
    /// a re-sign changes outside this layer and which is cheap to read. Never what a helper says
    #[serde(skip)]
    pub uncached: bool,
    /// Files and directories holding the store's credentials or data, which an agent's sandbox
    /// must not reach (a token file, a local cache); `~/` is the user's home
    #[serde(default)]
    pub private_paths: Vec<String>,
    /// Environment variables holding the store's credentials, kept from agents
    #[serde(default)]
    pub private_env: Vec<String>,
    /// Further variables a helper reads to reach and sign in to its store (`NAME_*` for a
    /// prefix), passed to it beyond the base list
    #[serde(default)]
    pub env: Vec<String>,
}

pub trait Store {
    fn caps(&self) -> Result<Caps>;
    /// Raw names; `Guarded` validates, sorts and dedups them.
    fn list(&self) -> Result<Vec<String>>;
    /// Missing names are absent from the map.
    fn get(&self, names: &[Name]) -> Result<BTreeMap<Name, Zeroizing<Vec<u8>>>>;
    fn put(&self, name: &Name, value: &[u8]) -> Result<()>;
    fn delete(&self, name: &Name) -> Result<()>;
    /// Absent = no metadata. Present but unparsable = error (never "empty").
    fn meta_get(&self, names: &[Name]) -> Result<BTreeMap<Name, Meta>>;
    fn meta_put(&self, name: &Name, meta: &Meta) -> Result<()>;
}

impl<S: Store + ?Sized> Store for Box<S> {
    fn caps(&self) -> Result<Caps> {
        (**self).caps()
    }
    fn list(&self) -> Result<Vec<String>> {
        (**self).list()
    }
    fn get(&self, names: &[Name]) -> Result<BTreeMap<Name, Zeroizing<Vec<u8>>>> {
        (**self).get(names)
    }
    fn put(&self, name: &Name, value: &[u8]) -> Result<()> {
        (**self).put(name, value)
    }
    fn delete(&self, name: &Name) -> Result<()> {
        (**self).delete(name)
    }
    fn meta_get(&self, names: &[Name]) -> Result<BTreeMap<Name, Meta>> {
        (**self).meta_get(names)
    }
    fn meta_put(&self, name: &Name, meta: &Meta) -> Result<()> {
        (**self).meta_put(name, meta)
    }
}

fn refused(msg: &str) -> anyhow::Error {
    crate::Coded(crate::Code::Refused, msg.into()).into()
}

/// What one command or broker request has learnt from its store. It lives in the request's
/// context, so a broker never answers from what an earlier request read.
#[derive(Default)]
pub struct Cache {
    caps: Option<Caps>,
    names: Option<Vec<String>>,
    values: BTreeMap<String, Zeroizing<Vec<u8>>>,
    /// `None`: the store holds no metadata for it
    meta: BTreeMap<String, Option<Meta>>,
}

/// A store as the rest of pazz sees it: names checked, only what was asked for, metadata hosts
/// checked, capabilities enforced, and the agent write rules.
pub struct Guarded<'a, S> {
    store: S,
    caller: Caller,
    cache: &'a Mutex<Cache>,
}

impl<'a, S: Store> Guarded<'a, S> {
    pub fn new(store: S, caller: Caller, cache: &'a Mutex<Cache>) -> Self {
        Guarded { store, caller, cache }
    }

    fn with<T>(&self, f: impl FnOnce(&mut Cache) -> T) -> T {
        f(&mut self.cache.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn caps(&self) -> Result<Caps> {
        if let Some(c) = self.with(|c| c.caps.clone()) {
            return Ok(c);
        }
        let c = self.store.caps()?;
        self.with(|cache| cache.caps = Some(c.clone()));
        Ok(c)
    }

    /// Whether answers are kept for the rest of the request.
    fn cached(&self) -> Result<bool> {
        Ok(!self.caps()?.uncached)
    }

    /// Every name in the store, valid as a pazz name: a store can't hand pazz a path to misuse.
    pub fn names(&self) -> Result<Vec<String>> {
        if let Some(n) = self.with(|c| c.names.clone()) {
            return Ok(n);
        }
        let mut out: Vec<String> = self
            .store
            .list()?
            .into_iter()
            .filter(|n| Name::new(n).is_ok())
            .collect();
        out.sort();
        out.dedup();
        if self.cached()? {
            self.with(|c| c.names = Some(out.clone()));
        }
        Ok(out)
    }

    /// Whether writing `name` could replace something already stored. Case-insensitive: a store (a
    /// directory on macOS, a server matching names loosely) may treat `DB-URL` and `db-url` as one.
    pub fn taken(&self, name: &str) -> Result<bool> {
        Ok(self.names()?.iter().any(|n| n.eq_ignore_ascii_case(name)))
    }

    /// Reads these entries' values and metadata in one request each, where answers are kept.
    pub fn prefetch(&self, names: &[&str]) -> Result<()> {
        self.prefetch_meta(names)?;
        self.prefetch_values(names)
    }

    /// Metadata decides whether a secret is a placeholder: failing to read it must stop a release,
    /// never make a host-tagged secret look untagged.
    pub fn prefetch_meta(&self, names: &[&str]) -> Result<()> {
        if !self.cached()? || !self.caps()?.meta {
            return Ok(());
        }
        let missing = self.with(|c| {
            names
                .iter()
                .filter(|n| !c.meta.contains_key(**n))
                .map(|n| Name::new(n))
                .collect::<Result<Vec<_>>>()
        })?;
        if missing.is_empty() {
            return Ok(());
        }
        let mut got = self.store.meta_get(&missing)?;
        let mut found = Vec::new();
        for n in missing {
            let m = got.remove(&n);
            if let Some(m) = &m {
                check_hosts(m)?;
            }
            found.push((n.as_str().to_string(), m));
        }
        self.with(|c| c.meta.extend(found));
        Ok(())
    }

    fn prefetch_values(&self, names: &[&str]) -> Result<()> {
        if !self.cached()? {
            return Ok(());
        }
        let missing = self.with(|c| {
            names
                .iter()
                .filter(|n| !c.values.contains_key(**n))
                .map(|n| Name::new(n))
                .collect::<Result<Vec<_>>>()
        })?;
        if missing.is_empty() {
            return Ok(());
        }
        let mut got = self.store.get(&missing)?;
        // only what was asked for
        self.with(|c| {
            for n in missing {
                if let Some(v) = got.remove(&n) {
                    c.values.insert(n.as_str().to_string(), v);
                }
            }
        });
        Ok(())
    }

    /// Whether the store gives a value for this listed entry.
    pub fn readable(&self, name: &str) -> Result<bool> {
        if !self.cached()? {
            return Ok(true);
        }
        self.prefetch_values(&[name])?;
        Ok(self.with(|c| c.values.contains_key(name)))
    }

    pub fn get(&self, name: &str) -> Result<Zeroizing<Vec<u8>>> {
        let found = if self.cached()? {
            self.prefetch_values(&[name])?;
            self.with(|c| c.values.get(name).cloned())
        } else {
            let n = Name::new(name)?;
            self.store.get(std::slice::from_ref(&n))?.remove(&n)
        };
        found.with_context(|| format!("{} not found", clean(name)))
    }

    /// A listed entry's value as text, without trailing newlines; none when the store gives no
    /// value for it.
    pub fn text(&self, name: &str) -> Result<Option<Zeroizing<String>>> {
        if !self.readable(name)? {
            return Ok(None);
        }
        let v = self.get(name)?;
        Ok(Some(Zeroizing::new(
            String::from_utf8_lossy(&v).trim_end_matches('\n').to_string(),
        )))
    }

    /// The entry's metadata; none when the store keeps none.
    pub fn meta(&self, name: &str) -> Result<Meta> {
        if !self.caps()?.meta {
            return Ok(Meta::default());
        }
        if self.cached()? {
            self.prefetch_meta(&[name])?;
            return Ok(self.with(|c| c.meta.get(name).cloned().flatten()).unwrap_or_default());
        }
        let n = Name::new(name)?;
        let m = self
            .store
            .meta_get(std::slice::from_ref(&n))?
            .remove(&n)
            .unwrap_or_default();
        check_hosts(&m)?;
        Ok(m)
    }

    fn writable(&self) -> Result<()> {
        if !self.caps()?.write {
            return Err(refused(
                "this vault's backend is read-only; change values in the store itself",
            ));
        }
        Ok(())
    }

    /// Agents never remove from a store that keeps no history to undo it with.
    pub fn may_delete(&self) -> Result<()> {
        if self.caller.is_agent() && !self.caps()?.history {
            return Err(refused(
                "removing from this vault's store is for the user, not an agent",
            ));
        }
        Ok(())
    }

    pub fn put(&self, name: &str, value: &[u8]) -> Result<()> {
        let n = Name::new(name)?;
        self.writable()?;
        // the store may keep no earlier version to go back to
        if self.caller.is_agent() && !self.caps()?.history && self.taken(name)? {
            return Err(refused(
                "replacing a value in this vault's store is for the user, not an agent",
            ));
        }
        self.store.put(&n, value)?;
        if self.cached()? {
            self.with(|c| {
                c.values.insert(name.to_string(), Zeroizing::new(value.to_vec()));
                if let Some(p) = c.names.as_mut()
                    && !p.iter().any(|x| x == name)
                {
                    p.push(name.to_string());
                    p.sort();
                }
            });
        }
        Ok(())
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        self.may_delete()?;
        self.writable()?;
        let n = Name::new(name)?;
        self.store.delete(&n)?;
        self.with(|c| {
            c.values.remove(name);
            c.meta.remove(name);
            if let Some(p) = c.names.as_mut() {
                p.retain(|x| x != name);
            }
        });
        Ok(())
    }

    pub fn meta_put(&self, name: &str, meta: &Meta) -> Result<()> {
        self.writable()?;
        if !self.caps()?.meta {
            return Err(refused("this vault's backend keeps no keywords, descriptions or hosts"));
        }
        let n = Name::new(name)?;
        self.store.meta_put(&n, meta)?;
        if self.cached()? {
            self.with(|c| c.meta.insert(name.to_string(), Some(meta.clone())));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A store that keeps no history and answers whatever it was set up with.
    #[derive(Default)]
    struct Fake {
        names: Vec<String>,
        extra: bool,
        hosts: Vec<String>,
        puts: RefCell<Vec<String>>,
    }

    impl Store for Fake {
        fn caps(&self) -> Result<Caps> {
            Ok(Caps {
                write: true,
                meta: true,
                ..Default::default()
            })
        }
        fn list(&self) -> Result<Vec<String>> {
            Ok(self.names.clone())
        }
        fn get(&self, names: &[Name]) -> Result<BTreeMap<Name, Zeroizing<Vec<u8>>>> {
            let mut out: BTreeMap<Name, Zeroizing<Vec<u8>>> = names
                .iter()
                .map(|n| (n.clone(), Zeroizing::new(b"v".to_vec())))
                .collect();
            if self.extra {
                out.insert(Name::new("other/x")?, Zeroizing::new(b"leak".to_vec()));
            }
            Ok(out)
        }
        fn put(&self, name: &Name, _: &[u8]) -> Result<()> {
            self.puts.borrow_mut().push(name.to_string());
            Ok(())
        }
        fn delete(&self, _: &Name) -> Result<()> {
            Ok(())
        }
        fn meta_get(&self, names: &[Name]) -> Result<BTreeMap<Name, Meta>> {
            Ok(names
                .iter()
                .map(|n| {
                    (
                        n.clone(),
                        Meta {
                            hosts: self.hosts.clone(),
                            ..Default::default()
                        },
                    )
                })
                .collect())
        }
        fn meta_put(&self, _: &Name, _: &Meta) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn names_are_checked_and_only_asked_for_values_kept() {
        let cache = Mutex::default();
        let fake = Fake {
            names: vec!["b".into(), "../x".into(), "a".into(), "a".into(), ".git".into()],
            extra: true,
            ..Default::default()
        };
        let g = Guarded::new(fake, Caller::Human, &cache);
        assert_eq!(g.names().unwrap(), vec!["a", "b"]);
        g.prefetch(&["a"]).unwrap();
        assert!(g.with(|c| !c.values.contains_key("other/x")));
        assert!(g.get("zzz").is_ok_and(|v| *v == b"v"));
    }

    #[test]
    fn agents_cannot_replace_or_remove_where_there_is_no_history() {
        let cache = Mutex::default();
        let fake = Fake {
            names: vec!["proj/DB-URL".into()],
            ..Default::default()
        };
        let g = Guarded::new(fake, Caller::Session, &cache);
        assert!(g.put("proj/db-url", b"x").is_err());
        assert!(g.delete("proj/new").is_err());
        g.put("proj/new", b"x").unwrap();
        let cache = Mutex::default();
        let human = Guarded::new(Fake::default(), Caller::Human, &cache);
        human.put("proj/db-url", b"x").unwrap();
        human.delete("proj/db-url").unwrap();
    }

    #[test]
    fn hosts_from_a_store_must_be_hostnames() {
        let cache = Mutex::default();
        let fake = Fake {
            names: vec!["k".into()],
            hosts: vec!["*".into()],
            ..Default::default()
        };
        assert!(Guarded::new(fake, Caller::Human, &cache).meta("k").is_err());
    }
}
