//! PolyZing: a self-hosted Polymarket notification hub. The `polyzing` binary and its command line.

use std::fmt::Display;
use std::io::{self, Write};
use std::process::ExitCode;

use polyzing::cli::{self, Exit};
use polyzing_app::config::Env;

fn main() -> ExitCode {
    let command = match cli::parse(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(error) => {
            report(format_args!("{error}\n\n{}", cli::USAGE));
            return exit(Exit::Usage);
        }
    };
    let env = match Env::from_process() {
        Ok(env) => env,
        Err(error) => {
            report(error);
            return exit(Exit::Failure);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            report(format_args!("cannot start the async runtime: {error}"));
            return exit(Exit::Failure);
        }
    };
    exit(runtime.block_on(cli::run(command, env)))
}

/// Writes `message` to stderr. A failed write has nowhere better to go, so it is dropped.
fn report(message: impl Display) {
    let _ = writeln!(io::stderr(), "polyzing: {message}");
}

fn exit(exit: Exit) -> ExitCode {
    ExitCode::from(exit.code())
}
