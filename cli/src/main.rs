//! `gfct`: GitFacet CLI.
//!
//! `gfct auth login --url <gateway>` authenticates via OIDC (authorization code + PKCE,
//! loopback callback on 127.0.0.1), saves the identity token for that gateway origin only,
//! and configures `gfct` as git's credential helper for that host (similar to `gh auth login`).
//! `gfct auth git-credential` is invoked by git, not manually.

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
    /// Authenticate with a GitFacet gateway.
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
}

#[derive(Subcommand)]
enum AuthCommand {
    /// Log in to a gateway via OIDC and configure git for its origin.
    Login(login::LoginArgs),
    /// Git credential helper (invoked by git: get, store, erase).
    #[command(name = "git-credential", hide = true)]
    GitCredential {
        /// Operation requested by git.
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
            eprintln!("gfct: {e:#}");
            ExitCode::FAILURE
        }
    }
}
