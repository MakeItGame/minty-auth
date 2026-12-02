//! Operator commands, run as subcommands of the same binary, for example
//! `minty-auth site add ...`. They are the only way to register sites.

use std::path::Path;

use sqlx::PgPool;

use crate::keys;
use crate::sites::{self, Site};

pub const USAGE: &str = "\
Minty Auth

USAGE:
    minty-auth [serve]                Start the server (the default)
    minty-auth site add --name NAME --redirect-uri URI [--redirect-uri URI ...]
                        [--public] [--sector-id ID]
                                      Register a site and print its client ID
                                      and secret (the secret is shown once)
    minty-auth site list              List registered sites
    minty-auth site show CLIENT_ID    Show one site
    minty-auth site set-redirect-uris CLIENT_ID --redirect-uri URI [...]
                                      Replace a site's redirect URIs
    minty-auth site new-secret CLIENT_ID
                                      Replace a site's secret (the old one stops
                                      working at once)
    minty-auth site remove CLIENT_ID  Remove a site. Its users can no longer
                                      sign in there.
    minty-auth rotate-signing-key     Add a new token-signing key to
                                      MINTY_KEYS_DIR. Restart to start using it.
    minty-auth help                   Show this text

Site options:
    --public        For apps that can't keep a secret (single-page apps, mobile
                    apps). They sign in with PKCE only.
    --sector-id ID  Sites that share a sector see the same user IDs. Defaults to
                    the host of the first https redirect URI. Can't be changed
                    later. Use it only for several registrations of one site.

ENVIRONMENT:
    DATABASE_URL         PostgreSQL connection string (site commands)
    MINTY_KEYS_DIR       Token-signing key directory (default: keys)
    MINTY_HMAC_KEY_FILE  Per-site ID key file (server only)
";

/// A parsed admin command.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Serve,
    Help,
    SiteAdd {
        name: String,
        redirect_uris: Vec<String>,
        public: bool,
        sector_id: Option<String>,
    },
    SiteList,
    SiteShow(String),
    SiteSetRedirectUris {
        client_id: String,
        redirect_uris: Vec<String>,
    },
    SiteNewSecret(String),
    SiteRemove(String),
    RotateSigningKey,
}

impl Command {
    pub fn needs_database(&self) -> bool {
        !matches!(
            self,
            Command::Serve | Command::Help | Command::RotateSigningKey
        )
    }
}

/// Parses the command line (without the program name).
pub fn parse_args(args: &[String]) -> Result<Command, String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] | ["serve"] => Ok(Command::Serve),
        ["help" | "--help" | "-h"] => Ok(Command::Help),
        ["rotate-signing-key"] => Ok(Command::RotateSigningKey),
        ["site", "list"] => Ok(Command::SiteList),
        ["site", "show", id] => Ok(Command::SiteShow(id.to_string())),
        ["site", "new-secret", id] => Ok(Command::SiteNewSecret(id.to_string())),
        ["site", "remove", id] => Ok(Command::SiteRemove(id.to_string())),
        ["site", "set-redirect-uris", id, rest @ ..] => {
            let options = parse_options(rest)?;
            if options.name.is_some() || options.public || options.sector_id.is_some() {
                return Err("set-redirect-uris takes only --redirect-uri".into());
            }
            sites::check_redirect_uris(&options.redirect_uris)?;
            Ok(Command::SiteSetRedirectUris {
                client_id: id.to_string(),
                redirect_uris: options.redirect_uris,
            })
        }
        ["site", "add", rest @ ..] => {
            let options = parse_options(rest)?;
            let name = options.name.ok_or("--name is required")?;
            sites::check_name(&name)?;
            sites::check_redirect_uris(&options.redirect_uris)?;
            if let Some(sector) = &options.sector_id
                && (sector.is_empty() || sector.len() > 255 || sector.chars().any(char::is_control))
            {
                return Err("--sector-id must be 1 to 255 characters".into());
            }
            Ok(Command::SiteAdd {
                name,
                redirect_uris: options.redirect_uris,
                public: options.public,
                sector_id: options.sector_id,
            })
        }
        _ => Err(format!("unknown command: {}", words.join(" "))),
    }
}

#[derive(Default)]
struct Options {
    name: Option<String>,
    redirect_uris: Vec<String>,
    public: bool,
    sector_id: Option<String>,
}

fn parse_options(words: &[&str]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut iter = words.iter();
    while let Some(word) = iter.next() {
        let (flag, inline) = match word.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value.to_string())),
            _ => (*word, None),
        };
        let mut value = || {
            inline
                .clone()
                .or_else(|| iter.next().map(|v| v.to_string()))
                .ok_or(format!("{flag} needs a value"))
        };
        match flag {
            "--name" => options.name = Some(value()?),
            "--redirect-uri" => options.redirect_uris.push(value()?),
            "--sector-id" => options.sector_id = Some(value()?),
            "--public" if inline.is_none() => options.public = true,
            other => return Err(format!("unknown option: {other}")),
        }
    }
    Ok(options)
}

fn describe(site: &Site) -> String {
    let kind = if site.is_public() {
        "public (PKCE only)"
    } else {
        "confidential (client secret)"
    };
    let mut out = format!(
        "{}\n  client_id:  {}\n  type:       {kind}\n  sector:     {}\n  added:      {}\n",
        site.name, site.client_id, site.sector_id, site.created_on
    );
    for uri in &site.redirect_uris {
        out.push_str(&format!("  redirect:   {uri}\n"));
    }
    out
}

/// Runs a site or key command and returns what to print.
pub async fn run(
    command: Command,
    pool: Option<&PgPool>,
    keys_dir: &Path,
) -> Result<String, String> {
    let db = || pool.ok_or_else(|| "DATABASE_URL is required".to_string());
    let db_error = |e: sqlx::Error| format!("database error: {e}");
    match command {
        Command::Serve => Err("serve is handled by main".into()),
        Command::Help => Ok(USAGE.to_string()),
        Command::RotateSigningKey => {
            let path = keys::create_signing_key(keys_dir)?;
            Ok(format!(
                "Created {}.\nRestart the server to sign with it. Keep older keys for at least \
                 10 minutes so tokens already issued still verify, then delete them.\n",
                path.display()
            ))
        }
        Command::SiteList => {
            let sites = sites::list(db()?).await.map_err(db_error)?;
            if sites.is_empty() {
                return Ok("No sites registered. Add one with `minty-auth site add`.\n".into());
            }
            Ok(sites.iter().map(describe).collect::<Vec<_>>().join("\n"))
        }
        Command::SiteShow(id) => match sites::find(db()?, &id).await.map_err(db_error)? {
            Some(site) => Ok(describe(&site)),
            None => Err(format!("no site with client ID {id}")),
        },
        Command::SiteAdd {
            name,
            redirect_uris,
            public,
            sector_id,
        } => {
            let client_id = sites::new_client_id();
            let secret = (!public).then(sites::new_secret);
            let sector_id =
                sector_id.unwrap_or_else(|| sites::default_sector(&redirect_uris, &client_id));
            let site = Site {
                client_id,
                name,
                redirect_uris,
                sector_id,
                secret_hash: secret.as_deref().map(sites::hash_secret),
                created_on: String::new(),
            };
            sites::insert(db()?, &site).await.map_err(db_error)?;
            let site = sites::find(db()?, &site.client_id)
                .await
                .map_err(db_error)?
                .ok_or("site vanished after insert")?;
            let mut out = format!("Added {}", describe(&site));
            match secret {
                Some(secret) => out.push_str(&format!(
                    "  secret:     {secret}\n\nStore the secret in the site's configuration now. \
                     It is not shown again and Minty Auth keeps only a hash.\n"
                )),
                None => out.push_str("\nPublic site: no secret. It must use PKCE (S256).\n"),
            }
            Ok(out)
        }
        Command::SiteSetRedirectUris {
            client_id,
            redirect_uris,
        } => {
            if sites::set_redirect_uris(db()?, &client_id, &redirect_uris)
                .await
                .map_err(db_error)?
            {
                Ok(format!("Updated redirect URIs for {client_id}.\n"))
            } else {
                Err(format!("no site with client ID {client_id}"))
            }
        }
        Command::SiteNewSecret(client_id) => {
            let site = sites::find(db()?, &client_id)
                .await
                .map_err(db_error)?
                .ok_or(format!("no site with client ID {client_id}"))?;
            if site.is_public() {
                return Err(format!("{client_id} is a public site and has no secret"));
            }
            let secret = sites::new_secret();
            sites::set_secret_hash(db()?, &client_id, Some(&sites::hash_secret(&secret)))
                .await
                .map_err(db_error)?;
            Ok(format!(
                "New secret for {client_id}: {secret}\nThe old secret no longer works. \
                 This one is not shown again.\n"
            ))
        }
        Command::SiteRemove(client_id) => {
            if sites::remove(db()?, &client_id).await.map_err(db_error)? {
                Ok(format!("Removed {client_id}.\n"))
            } else {
                Err(format!("no site with client ID {client_id}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn parses_site_commands() {
        assert_eq!(parse_args(&[]), Ok(Command::Serve));
        assert_eq!(parse_args(&args("site list")), Ok(Command::SiteList));
        assert_eq!(
            parse_args(&args(
                "site add --name Shop --redirect-uri https://shop.example/cb \
                 --redirect-uri=http://localhost:3000/cb --public"
            )),
            Ok(Command::SiteAdd {
                name: "Shop".into(),
                redirect_uris: vec![
                    "https://shop.example/cb".into(),
                    "http://localhost:3000/cb".into()
                ],
                public: true,
                sector_id: None,
            })
        );
        assert!(parse_args(&args("site add --name Shop")).is_err());
        assert!(parse_args(&args("site add --redirect-uri https://a.example/cb")).is_err());
        assert!(
            parse_args(&args(
                "site add --name Shop --redirect-uri http://shop.example/cb"
            ))
            .is_err()
        );
        assert!(parse_args(&args("site add --name Shop --bogus x")).is_err());
        assert!(parse_args(&args("site frobnicate")).is_err());
    }
}
