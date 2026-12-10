//! `gfct` : CLI GitFacet.
//!
//! `gfct auth login --url <passerelle>` connecte la personne par OIDC (code d'autorisation +
//! PKCE, retour sur 127.0.0.1), enregistre le jeton d'identité pour cette seule passerelle
//! et déclare `gfct` comme assistant d'identifiants de git pour cette adresse, à la manière
//! de `gh auth login`. `gfct auth git-credential` est appelée par git, jamais à la main.

mod credential;
mod login;
mod store;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "gfct", version, about = "GitFacet CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Authentification auprès d'une passerelle GitFacet.
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
}

#[derive(Subcommand)]
enum AuthCommand {
    /// Se connecter à une passerelle par OIDC et configurer git pour son adresse.
    Login(login::LoginArgs),
    /// Assistant d'identifiants de git (appelé par git : get, store, erase).
    #[command(name = "git-credential", hide = true)]
    GitCredential {
        /// Opération demandée par git.
        operation: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Auth { command } => match command {
            AuthCommand::Login(args) => login::run(args),
            AuthCommand::GitCredential { operation } => credential::run(&operation),
        },
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("gfct : {e:#}");
            ExitCode::FAILURE
        }
    }
}
