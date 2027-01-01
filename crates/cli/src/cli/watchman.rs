// SPDX-License-Identifier: MPL-2.0

use super::{
    daemon::{DaemonOptions, StartedBy, run_daemon},
    imp::{DAEMON_LABEL, print_help},
    launch::{LaunchError, Launcher, Location},
};
use crate::{
    bser,
    commands::resolve_path_argument,
    conversation::{BSER, Conversation, JSON},
    error::CommandError,
    json::Style,
    logging::{LogOutput, Threshold, print_line},
    paths::DefaultFiles,
    pdu::{Encoding, Message, read_command, read_persistent_command, write_message},
    session::{WATCHMAN_VERSION, response},
    system::bytes_of,
    value::Value,
};
use clap::{CommandFactory, FromArgMatches, Parser};
use std::{
    ffi::OsString,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use tracing::info_span;

pub const TOOL_LABEL: &str = "cli";

const COMMON_COMMANDS: &str = "\
Common commands:
  watch-project <DIR>        Watch the project that contains a directory
  watch-list                 List the watched directories
  watch-del <DIR>            Stop watching a directory
  since <DIR> <CLOCK>        List what changed after a token from `clock`
  clock <DIR>                Print a token for this point in the watch's history
  shutdown-server            Stop the daemon

`watchgoose watchman list-capabilities` prints all capabilities, including the commands.
Each command appears with the prefix `cmd-`, which isn't part of its name.
Watchgoose also has commands of its own. To see them, run `watchgoose --help`.";

/// Watches files and tells you when they change, using Watchman's commands
#[derive(Debug, Parser)]
#[command(
    name = "watchman",
    no_binary_name = true,
    disable_version_flag = true,
    after_help = COMMON_COMMANDS
)]
struct Args {
    /// Show the version of Watchman that this is compatible with
    #[arg(short = 'v', long)]
    version: bool,

    /// Path to the daemon's socket
    #[arg(
        short = 'U',
        long = "sockname",
        visible_short_alias = 'u',
        visible_alias = "unix-listener-path",
        value_name = "PATH"
    )]
    socket: Option<PathBuf>,

    // <llm-prose>
    // This has no effect on Unix, where named pipes don't exist. We still accept it
    // there, because Watchman's Python client always passes it.
    // </llm-prose>
    #[arg(long, value_name = "PATH", hide = true)]
    named_pipe_path: Option<PathBuf>,

    #[command(flatten)]
    daemon: DaemonOptions,

    /// Path to your settings (default: ~/.config/watchgoose/config.toml)
    #[arg(long, value_name = "PATH")]
    config_file: Option<PathBuf>,

    #[arg(long, value_name = "DIR", hide = true)]
    test_state_dir: Option<PathBuf>,

    /// Keep printing messages from the daemon, for example from a subscription
    #[arg(short = 'p', long)]
    persistent: bool,

    /// Read one command from stdin, as JSON or BSER
    #[arg(short = 'j', long)]
    json_command: bool,

    /// How to print messages: json, bser or bser-v2
    #[arg(long, value_name = "ENCODING", value_parser = parse_encoding)]
    output_encoding: Option<Encoding>,

    /// How to talk to the daemon: json, bser or bser-v2
    #[arg(long, value_name = "ENCODING", value_parser = parse_encoding)]
    server_encoding: Option<Encoding>,

    /// Run the daemon in this process
    #[arg(short = 'f', long)]
    foreground: bool,

    /// Print indented JSON, even if stdout isn't a terminal
    #[arg(long, overrides_with = "no_pretty")]
    pretty: bool,

    /// Print each JSON message on one line
    #[arg(long, overrides_with = "pretty")]
    no_pretty: bool,

    // <llm-prose>
    // Watchman's clients and scripts pass these options, and all of them ask for what
    // watchgoose always does.
    // </llm-prose>
    #[arg(long, hide = true)]
    no_spawn: bool,

    #[arg(long, hide = true)]
    no_local: bool,

    #[arg(short = 'S', long, hide = true)]
    no_site_spawner: bool,

    #[arg(long, hide = true)]
    spawned: bool,

    /// The command to run, followed by its arguments
    #[arg(value_name = "COMMAND")]
    command: Vec<OsString>,
}

impl Args {
    fn parse_as(name: &str, args: &[OsString]) -> Result<Self, clap::Error> {
        let usage = format!("{name} [OPTIONS] [COMMAND]...");
        let mut command = Self::command().override_usage(usage);
        let matches = command.try_get_matches_from_mut(args)?;
        Self::from_arg_matches(&matches)
    }

    fn location(&self) -> Location {
        // <llm-prose>
        // Watchman's Python client passes both options, using `None` for the one that
        // isn't set.
        // </llm-prose>
        let is_set = |path: &&PathBuf| path.as_path() != Path::new("None");
        let named_pipe = self.named_pipe_path.as_ref().filter(|_| cfg!(windows));
        let sockets = [named_pipe, self.socket.as_ref()];
        Location {
            socket: sockets.into_iter().flatten().find(is_set).cloned(),
            config_file: self.config_file.clone(),
            test_state_dir: self.test_state_dir.clone(),
            default_files: DefaultFiles::OfUser,
        }
    }
}

fn parse_encoding(name: &str) -> Result<Encoding, String> {
    match name {
        "json" => Ok(Encoding::Json(Style::Compact)),
        "bser" => Ok(Encoding::Bser(bser::Version::V1)),
        "bser-v2" => Ok(BSER),
        _ => Err("use one of json, bser or bser-v2".to_owned()),
    }
}

pub fn accepts(args: &[OsString]) -> bool {
    Args::parse_as("watchman", args).is_ok()
}

pub fn main(name: &str, args: &[OsString]) -> ExitCode {
    let args = match Args::parse_as(name, args) {
        Ok(args) => args,
        Err(error) => {
            if error.use_stderr() {
                let _ = error.print();
                return ExitCode::FAILURE;
            }
            let printed = print_help(&error);
            return finish(
                TOOL_LABEL,
                printed.map_err(|error| CliError::Failed(cant_write(&error))),
            );
        }
    };
    let (label, result) = if args.version {
        let written = writeln!(io::stdout(), "{WATCHMAN_VERSION}");
        (TOOL_LABEL, written.map_err(|error| CliError::Failed(cant_write(&error))))
    } else if args.foreground && (args.json_command || !args.command.is_empty()) {
        let message = "`--foreground` runs the daemon, so leave out the command";
        (TOOL_LABEL, Err(CliError::Failed(message.to_owned())))
    } else if args.foreground {
        let started_by = if args.spawned {
            StartedBy::CommandLineTool
        } else {
            StartedBy::SomethingElse
        };
        let result = run_daemon(&args.location(), &args.daemon, started_by);
        (DAEMON_LABEL, result.map_err(CliError::Failed))
    } else {
        (TOOL_LABEL, run_client(args))
    };
    finish(label, result)
}

fn finish(label: &str, result: Result<(), CliError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::AlreadyPrinted) => ExitCode::FAILURE,
        Err(CliError::Failed(message)) => {
            // <llm-prose>
            // Using `error!` would hide the failure when `--log-level=0` is set.
            // </llm-prose>
            print_line(label, &message);
            ExitCode::FAILURE
        }
    }
}

enum CliError {
    AlreadyPrinted,
    Failed(String),
}

impl From<String> for CliError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

impl From<LaunchError> for CliError {
    fn from(error: LaunchError) -> Self {
        Self::Failed(match error {
            LaunchError::CannotConnect { socket, error, reason } => {
                let socket = socket.display();
                let reason = reason.map(|reason| format!("\n{reason}"));
                let reason = reason.unwrap_or_default();
                format!("unable to talk to your watchman on {socket}! ({error}){reason}")
            }
            LaunchError::NotRunning { .. } => error.to_string(),
            LaunchError::Failed(message) => message,
        })
    }
}

fn warn(message: &str) {
    // <llm-prose>
    // `warn!` would print nothing because the client logs only errors.
    // </llm-prose>
    print_line(TOOL_LABEL, &format!("warning: {message}"));
}

fn run_client(args: Args) -> Result<(), CliError> {
    LogOutput::install(Threshold::Errors);
    let _span = info_span!("cli", label = %TOOL_LABEL).entered();
    let mut message = read_request(&args)?;
    let sent_bser = message.as_ref().and_then(|message| match message.encoding {
        Encoding::Json(_) => None,
        Encoding::Bser(_) => Some(message.encoding),
    });
    let is_pretty =
        if args.no_pretty { false } else { args.pretty || io::stdout().is_terminal() };
    let output = Output {
        encoding: args.output_encoding.or(sent_bser).unwrap_or(Encoding::Json(
            if is_pretty { Style::Pretty } else { Style::Compact },
        )),
        is_persistent: args.persistent,
        command: message.as_ref().and_then(command_name).unwrap_or_default(),
    };
    // <llm-prose>
    // We talk JSON to the daemon when printing JSON so the daemon can omit only
    // individual non-UTF-8 file names. Converting a BSER answer here would force us to
    // drop the whole `files` field.
    // </llm-prose>
    let server_encoding =
        args.server_encoding.or(sent_bser).unwrap_or(match output.encoding {
            Encoding::Json(_) => JSON,
            Encoding::Bser(_) => Encoding::Bser(bser::Version::V1),
        });
    let checked = match &mut message {
        Some(Message { duplicate_key: Some(key), .. }) => {
            Err(CommandError::duplicate_key(key))
        }
        Some(Message { value: Value::Array(words), .. }) if !words.is_empty() => {
            resolve_path_argument(words)
        }
        Some(_) | None => Ok(()),
    };
    if let Err(error) = checked {
        return output.refuse(&error);
    }
    let request = message.map(|message| message.value);

    let launcher = Launcher::new(args.location(), warn)?;
    let stream = match launcher.connect() {
        Ok(stream) => stream,
        Err(error @ LaunchError::NotRunning { .. }) => {
            let error = Value::Text(error.to_string());
            output.print(&Value::Object(response([("error", error)])))?;
            return Err(CliError::AlreadyPrinted);
        }
        Err(error) => return Err(error.into()),
    };
    // <llm-prose>
    // `check` rejects a daemon in another container, and `shutdown-server` is how the
    // user stops one.
    // </llm-prose>
    if output.command != "shutdown-server" {
        launcher.check(&stream)?;
    }
    let mut conversation = Conversation::new(&stream);
    match request {
        Some(request) => {
            Ok(output.converse(&mut conversation, &request, server_encoding)?)
        }
        None => Ok(()),
    }
}

fn read_request(args: &Args) -> Result<Option<Message>, String> {
    if args.json_command {
        let stdin = io::stdin().lock();
        let message = if args.persistent {
            read_persistent_command(stdin)
        } else {
            read_command(stdin)
        };
        return message
            .map(Some)
            .map_err(|error| format!("failed to parse command from stdin: {error}"));
    }
    if args.command.is_empty() {
        return Ok(None);
    }
    let words = args.command.iter().map(|word| {
        let bytes = bytes_of(word).into_owned();
        String::from_utf8(bytes)
            .map_or_else(|error| Value::Bytes(error.into_bytes()), Value::Text)
    });
    let value = Value::Array(words.collect());
    Ok(Some(Message { value, duplicate_key: None, encoding: JSON }))
}

fn command_name(request: &Message) -> Option<String> {
    request.value.as_array()?.first()?.as_str().map(str::to_owned)
}

struct Output {
    encoding: Encoding,
    is_persistent: bool,
    command: String,
}

impl Output {
    fn converse(
        &self,
        conversation: &mut Conversation<'_>,
        request: &Value,
        encoding: Encoding,
    ) -> Result<(), String> {
        let mut message = conversation.exchange(request, encoding)?;
        loop {
            self.print(&message)?;
            if !self.is_persistent {
                return Ok(());
            }
            message = conversation.receive()?;
        }
    }

    // <llm-prose>
    /// We bypass `print` because it formats pretty `version` answers as text, dropping
    /// `cli_validated`.
    // </llm-prose>
    fn refuse(&self, error: &CommandError) -> Result<(), CliError> {
        let mut message = response([("error", Value::Text(error.to_string()))]);
        message.insert("cli_validated".to_owned(), Value::Bool(true));
        write_message(&mut io::stdout(), &Value::Object(message), self.encoding)
            .map_err(|error| cant_write(&error))?;
        Err(CliError::AlreadyPrinted)
    }

    fn print(&self, message: &Value) -> Result<(), String> {
        let mut stdout = io::stdout().lock();
        let result = match self.encoding {
            Encoding::Json(Style::Pretty) if self.command == "version" => {
                write_version(&mut stdout, message)
            }
            encoding @ (Encoding::Json(_) | Encoding::Bser(_)) => {
                write_message(&mut stdout, message, encoding)
            }
        };
        result.map_err(|error| cant_write(&error))
    }
}

fn cant_write(error: &io::Error) -> String {
    format!("can't write to stdout: {error}")
}

fn write_version<W: Write>(out: &mut W, message: &Value) -> io::Result<()> {
    for key in ["error", "version", "buildinfo"] {
        if let Some(text) = message.get(key).and_then(Value::as_str) {
            writeln!(out, "{key}: {text}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::Command;

    fn socket(args: &[&str]) -> Option<PathBuf> {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        Args::parse_as("watchman", &args).expect("the options exist").location().socket
    }

    const NAMED_PIPE: &str = r"--named-pipe-path=\\.\pipe\watchgoose-named";

    #[cfg(windows)]
    #[test]
    fn a_named_pipe_wins_over_a_socket() {
        let named_pipe = Some(PathBuf::from(r"\\.\pipe\watchgoose-named"));
        assert_eq!(socket(&[NAMED_PIPE]), named_pipe);
        for option in ["--sockname=other", "--unix-listener-path=None"] {
            assert_eq!(socket(&[option, NAMED_PIPE]), named_pipe);
            assert_eq!(socket(&[NAMED_PIPE, option]), named_pipe);
        }
        let other = Some(PathBuf::from("other"));
        assert_eq!(socket(&["--sockname=other"]), other);
        assert_eq!(socket(&["--sockname=other", "--named-pipe-path=None"]), other);
    }

    #[cfg(not(windows))]
    #[test]
    fn a_named_pipe_has_no_effect() {
        assert_eq!(socket(&[NAMED_PIPE]), None);
        assert_eq!(
            socket(&["--unix-listener-path=/sock", NAMED_PIPE]),
            Some(PathBuf::from("/sock"))
        );
        assert_eq!(
            socket(&["--unix-listener-path=None", "--named-pipe-path=pipe"]),
            None
        );
    }

    #[test]
    fn the_help_only_names_commands_that_exist() {
        let named: Vec<&str> = COMMON_COMMANDS
            .lines()
            .filter_map(|line| line.strip_prefix("  ")?.split_whitespace().next())
            .collect();
        assert_eq!(named.len(), 6);
        for name in named {
            assert!(Command::find(name).is_some(), "{name}");
        }
    }
}
