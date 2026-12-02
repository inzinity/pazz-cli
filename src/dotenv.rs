//! `pazz import`: moves the secrets of `.env` files into the vault, where they are encrypted, signed
//! and scoped, and no longer sit in plaintext next to the code an agent reads.
use crate::ctx::Ctx;
use crate::{envs, guard, ops, store};
use anyhow::{Context, Result, bail};
use std::path::Path;
use zeroize::Zeroizing;

/// `KEY=value` pairs of a dotenv file: `export` prefixes, comments, single quotes (literal), double
/// quotes (with `\n`, `\"`, `\\` escapes, may span lines) and unquoted values with ` #` comments.
/// Errors name the line, never a value.
pub fn parse(text: &str) -> Result<Vec<(String, Zeroizing<String>)>> {
    let mut out = Vec::new();
    let mut rest = text;
    let mut line = 1;
    while !rest.is_empty() {
        let (l, after) = rest.split_once('\n').unwrap_or((rest, ""));
        let t = l.trim();
        if t.is_empty() || t.starts_with('#') {
            rest = after;
            line += 1;
            continue;
        }
        let t = t.strip_prefix("export ").map(str::trim_start).unwrap_or(t);
        // never echo the line: a malformed one is often part of a value (a PEM body, a bare URL)
        let Some((key, rest_of_line)) = t.split_once('=') else {
            bail!("line {line}: expected KEY=value");
        };
        let key = key.trim();
        if key.is_empty()
            || key.len() > 128
            || key.starts_with(|c: char| c.is_ascii_digit())
            || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            // `abc==`: base64 padding, not a variable
            || rest_of_line.starts_with('=')
        {
            bail!("line {line}: not a KEY=value line");
        }
        // the value starts after the first '=' of this line and may run over several lines
        let v = rest[l.find('=').unwrap() + 1..].trim_start_matches([' ', '\t']);
        let (value, consumed) = match v.chars().next() {
            Some(q @ ('"' | '\'')) => {
                let mut val = String::new();
                let mut chars = v[1..].char_indices();
                let mut end = None;
                while let Some((i, c)) = chars.next() {
                    match c {
                        '\\' if q == '"' => match chars.next() {
                            Some((_, 'n')) => val.push('\n'),
                            Some((_, 'r')) => val.push('\r'),
                            Some((_, 't')) => val.push('\t'),
                            Some((_, c)) => val.push(c),
                            None => break,
                        },
                        c if c == q => {
                            end = Some(i + 1);
                            break;
                        }
                        c => val.push(c),
                    }
                }
                let end = end.with_context(|| format!("line {line}: unclosed quote"))?;
                let after_quote = &v[1 + end..];
                let rest = after_quote.split_once('\n').map_or(after_quote, |x| x.0);
                let tail = rest.trim();
                if !(tail.is_empty() || tail.starts_with('#')) {
                    bail!("line {line}: unexpected text after the closing quote");
                }
                (val, v.len() - after_quote.len() + rest.len())
            }
            _ => {
                let raw = v.split_once('\n').map_or(v, |x| x.0);
                let val = raw.split_once(" #").map_or(raw, |x| x.0).trim();
                (val.to_string(), raw.len())
            }
        };
        let used = &v[..consumed];
        line += used.matches('\n').count() + 1;
        let after_value = &v[consumed..];
        rest = after_value.split_once('\n').map_or("", |x| x.1);
        out.retain(|(k, _): &(String, Zeroizing<String>)| k != key);
        out.push((key.to_string(), Zeroizing::new(value)));
    }
    Ok(out)
}

/// The environment a dotenv file is for, by its name: `.env` and `.env.local` hold shared values,
/// `.env.<env>` that environment. Templates hold no secrets and are refused.
pub fn env_of(file: &Path) -> Result<Option<String>> {
    let name = file.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    match name.strip_prefix(".env.") {
        None | Some("local") => Ok(None),
        Some("example" | "sample" | "template" | "defaults" | "dist") => {
            bail!("{name} is a template, not secrets")
        }
        Some(e) => {
            let e = e.strip_suffix(".local").unwrap_or(e);
            pazz_core::check_env(e)?;
            Ok(Some(e.to_string()))
        }
    }
}

/// A variable's name in the vault: `DB_URL` becomes `db-url`, which `pazz run` exports as `DB_URL`.
pub fn secret_name(key: &str) -> String {
    key.to_ascii_lowercase().replace('_', "-")
}

type Pairs = Vec<(String, Zeroizing<String>)>;

fn read(file: &Path) -> Result<(Option<String>, Pairs)> {
    let env = env_of(file)?;
    let text = Zeroizing::new(std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?);
    let pairs = parse(&text).with_context(|| file.display().to_string())?;
    let (ok, refused): (Vec<_>, Vec<_>) = pairs.into_iter().partition(|(k, _)| guard::env_allowed(k));
    for (k, _) in refused {
        eprintln!(
            "[pazz] skipping {}: that variable name can change how programs run",
            pazz_core::clean(&k)
        );
    }
    Ok((env, ok))
}

fn report(file: &Path, env: &Option<String>, done: &[String], skipped: &[String], dry: bool) {
    let verb = if dry { "would import" } else { "imported" };
    eprintln!(
        "[pazz] {} {verb} {}{}:",
        file.display(),
        done.len(),
        env.as_ref().map(|e| format!(" into @{e}")).unwrap_or_default()
    );
    for n in done {
        eprintln!("  {}", pazz_core::clean(n));
    }
    for n in skipped {
        eprintln!("  {} exists; kept (use -f to replace)", pazz_core::clean(n));
    }
}

fn hint(files: &[std::path::PathBuf]) {
    eprintln!("[pazz] the values are in the vault now; delete the plaintext once `pazz run` works:");
    for f in files {
        eprintln!("  rm {}", f.display());
    }
}

pub fn import(cx: &Ctx, files: &[std::path::PathBuf], force: bool, dry: bool) -> Result<()> {
    for file in files {
        let (env, pairs) = read(file)?;
        let (mut done, mut skipped) = (Vec::new(), Vec::new());
        let mut writes = Vec::new();
        for (k, v) in &pairs {
            let n = secret_name(k);
            // `.env` holds shared values and `.env.<env>` that environment, whatever this
            // directory's default environment is (as through the broker)
            let t = ops::scoped(
                cx,
                match &env {
                    Some(e) => store::target(cx, &format!("@{e}/{n}"))?,
                    None => store::target_without_env(&n)?,
                },
            )?;
            if cx.caller.is_agent() {
                envs::check_shared_write(cx, &t)?;
            } else if done.is_empty() && skipped.is_empty() && !dry {
                // one question per file: its values all go to the same level
                envs::confirm_shared_write(cx, &t)?;
            }
            if store::exists(cx, &t)? && !force {
                skipped.push(t);
            } else {
                done.push(t.clone());
                writes.push((t, v));
            }
        }
        let mut hints = Vec::new();
        if !dry {
            for (t, v) in writes {
                store::write(cx, &t, v.as_bytes())?;
                store::rotated(cx, &t)?;
                hints.extend(ops::host_hint(cx, &t, v.as_str()));
            }
            store::commit(
                &cx.age,
                &format!(
                    "import {} from {}",
                    done.len(),
                    file.file_name().unwrap_or_default().to_string_lossy()
                ),
            );
        }
        report(file, &env, &done, &skipped, dry);
        for h in hints {
            eprintln!("[pazz] {h}");
        }
    }
    if !dry {
        hint(files);
    }
    Ok(())
}

/// The same through the broker: this process reads the files, the broker stores each value.
#[cfg(unix)]
pub fn import_via(sock: &Path, files: &[std::path::PathBuf], force: bool, dry: bool) -> Result<()> {
    for file in files {
        let (env, pairs) = read(file)?;
        let names: Vec<String> = pairs.iter().map(|(k, _)| secret_name(k)).collect();
        if dry {
            report(file, &env, &names, &[], true);
            continue;
        }
        let (mut done, mut skipped) = (Vec::new(), Vec::new());
        for (k, v) in pairs {
            let r = crate::broker::call(
                sock,
                pazz_core::Req {
                    op: "insert".into(),
                    cwd: std::env::current_dir()?,
                    name: secret_name(&k),
                    value: Some(v),
                    force,
                    env: env.clone(),
                    ..Default::default()
                },
            );
            match r {
                Ok(r) => done.extend(r.names.iter().map(|n| n.trim_start_matches("stored ").to_string())),
                // like a local import: keep what's there, carry on with the rest
                Err(e) if !force && pazz_core::Code::of(&e) == pazz_core::Code::Exists => skipped.push(secret_name(&k)),
                Err(e) => return Err(e),
            }
        }
        report(file, &env, &done, &skipped, false);
    }
    if !dry {
        hint(files);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(text: &str) -> Vec<(String, String)> {
        parse(text)
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k, v.to_string()))
            .collect()
    }

    #[test]
    fn parses_the_common_forms() {
        let got = kv(concat!(
            "# comment\n",
            "\n",
            "A=plain\n",
            "export B = spaced  # note\n",
            "C='lit $x \\n'\n",
            "D=\"esc\\n\\\"q\\\"\"\n",
            "E=\"two\nlines\"\n",
            "F=\n",
            "G=has#hash\n",
            "A=later wins\n",
        ));
        assert_eq!(
            got,
            vec![
                ("B".into(), "spaced".into()),
                ("C".into(), "lit $x \\n".into()),
                ("D".into(), "esc\n\"q\"".into()),
                ("E".into(), "two\nlines".into()),
                ("F".into(), "".into()),
                ("G".into(), "has#hash".into()),
                ("A".into(), "later wins".into()),
            ]
        );
    }

    #[test]
    fn errors_name_the_line_never_the_value() {
        let e = parse("A=ok\nB=\"s3cret\n").unwrap_err().to_string();
        assert!(e.contains("line 2") && !e.contains("s3cret"), "{e}");
        let e = parse("A=ok\nnot a pair s3cret\n").unwrap_err().to_string();
        assert!(e.contains("line 2") && !e.contains("s3cret"), "{e}");
        let e = parse("1X=v\n").unwrap_err().to_string();
        assert!(e.contains("line 1"), "{e}");
        // a stray value line, a URL, base64: rejected without echoing them
        for bad in [
            "MIIEvQIBADANBgkqhkiG9w0+BAQEFAASC=x\n",
            "postgres://admin:hunter2@db/x?ssl=1\n",
            "c2VjcmV0dmFsdWU==\n",
        ] {
            let e = parse(bad).unwrap_err().to_string();
            assert!(
                !e.contains("hunter2") && !e.contains("MIIE") && !e.contains("c2Vj"),
                "{e}"
            );
        }
    }

    #[test]
    fn multibyte_after_a_closing_quote_does_not_panic() {
        assert_eq!(
            kv("A=\"x\" #é\nB=y\n"),
            vec![("A".into(), "x".into()), ("B".into(), "y".into())]
        );
    }

    #[test]
    fn file_names_choose_the_environment() {
        let env = |n: &str| env_of(Path::new(n));
        assert_eq!(env(".env").unwrap(), None);
        assert_eq!(env(".env.local").unwrap(), None);
        assert_eq!(env(".env.production").unwrap().as_deref(), Some("production"));
        assert_eq!(env("app/.env.dev.local").unwrap().as_deref(), Some("dev"));
        assert!(env(".env.example").is_err());
    }
}
