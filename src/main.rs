use firefoxvpn_openwrt::{config, settings};
use std::{env, path::Path, process};

const CONFIG_PATH: &str = "/etc/firefoxvpn/config.toml";
const TOKEN_PATH: &str = "/etc/firefoxvpn/tokens.json";
const PENDING_PATH: &str = "/etc/firefoxvpn/pending.json";

fn main() {
    let command = env::args().nth(1);

    match command.as_deref() {
        None | Some("--help") | Some("-h") => {
            print_help();
        }

        Some("--version") | Some("-v") => {
            print_version();
        }

        Some("--self-check") => {
            self_check();
        }

        Some("--show-policy") => {
            show_policy();
        }

        Some("--enable-kill-switch") => {
            set_kill_switch(true);
        }

        Some("--disable-kill-switch") => {
            set_kill_switch(false);
        }

        Some("--guardian-check") => {
            firefoxvpn_openwrt::guardian::client::check_connectivity();
        }

        Some("--proxy") => {
            if let Err(error) = firefoxvpn_openwrt::proxy::start() {
                eprintln!("Proxy error: {error}");
                process::exit(1)
            }
        }
        Some("--auth-status") => {
            auth_status();
        }

        Some("--logout") => {
            logout();
        }
        Some("--login") => {
            login();
        }

        Some("--resume-login") => {
            resume_login();
        }
        Some("--refresh") => {
            refresh_auth();
        }
        Some("--ensure-auth") => {
            ensure_auth();
        }
        Some(other) => {
            eprint!("Comman '{other}' doesn't exist.");
            eprint!("Run --help to see available commands.");
            process::exit(2);
        }
    }
}

fn print_help() {
    println!("FirefoxVPN OpenWrt");
    println!("Usage: firefoxvpn-openwrt <COMMAND>");
    println!();
    println!("Commands:");
    println!("  --help         Show help");
    println!("  --version      Show version");
    println!("  --self-check   Check runtime environment");
    println!("  --show-policy  Show routing policy");
    println!("  --enable-kill-switch  Enable Kill Switch");
    println!("  --disable-kill-switch Disable Kill Switch");
    println!("  --guardian-check  Test HTTPS connection to Guardian");
    println!("  --login        Start Firefox Account authentication");
    println!("  --refresh      Refresh OAuth access token");
    println!("  --ensure-auth  Ensure valid OAuth authentication");
    println!("  --resume-login Resume pending authentication");
    println!("  --auth-status  Show Firefox Account authentication status");
    println!("  --logout       Remove locally stored authentication data");
}

fn print_version() {
    println!("{} v{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
}

fn self_check() {
    println!("Runtime self-check");
    println!("------------------");
    println!("OS: {}", env::consts::OS);
    println!("Architecture: {}", env::consts::ARCH);
    println!("Family: {}", env::consts::FAMILY);
    println!("Status: OK");
}

fn show_policy() {
    let policy = load_policy();

    println!("FirefoxVPN Routing Policy");
    println!("-------------------------");

    println!(
        "Kill Switch: {}",
        if policy.kill_switch {
            "enabled"
        } else {
            "disabled"
        }
    );

    println!("TCP VPN Ports: {:?}", config::TCP_VPN_PORTS);
    println!("UDP VPN Ports: {:?}", config::UDP_VPN_PORTS);
    println!("UDP VPN Range: {:?}", config::UDP_VPN_RANGES);

    println!("Unsupported ports: Direct WAN");

    println!(
        "Disconnected: {}",
        if policy.kill_switch {
            "Block all client traffic"
        } else {
            "Direct WAN"
        }
    );
}

fn load_policy() -> config::RoutingPolicy {
    match settings::load_policy(Path::new(CONFIG_PATH)) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("Failed to load configuration: {error}");
            process::exit(1);
        }
    }
}

fn set_kill_switch(enabled: bool) {
    let mut policy = load_policy();

    if enabled {
        policy.enable_kill_switch();
    } else {
        policy.disable_kill_switch();
    }

    match settings::save_policy(Path::new(CONFIG_PATH), &policy) {
        Ok(()) => {
            println!(
                "Kill Switch {}",
                if enabled { "enabled" } else { "disabled" }
            );
        }
        Err(error) => {
            eprintln!("Failed to save configuration: {error}");
            process::exit(1)
        }
    }
}

fn auth_status() {
    use firefoxvpn_openwrt::auth::storage;

    println!("Firefox Account Status");
    println!("----------------------");

    let token_path = Path::new(TOKEN_PATH);
    let pending_path = Path::new(PENDING_PATH);

    if token_path.exists() {
        match storage::load_tokens(token_path) {
            Ok(tokens) => {
                println!("OAuth tokens: Found");
                println!(
                    "Access token: {}",
                    if tokens.is_expired() {
                        "Expired"
                    } else {
                        "Valid"
                    }
                );
                println!(
                    "Refresh token: {}",
                    if tokens.refresh_token.is_empty() {
                        "Missing"
                    } else {
                        "Available"
                    }
                );
            }
            Err(error) => {
                println!("OAuth tokens: Invalid ({error})");
            }
        }
    } else {
        println!("OAuth tokens: Not found");
    }

    println!(
        "Pending login: {}",
        if pending_path.exists() {
            "Found"
        } else {
            "Not found"
        }
    );
}

fn logout() {
    use firefoxvpn_openwrt::auth::{pending, storage};

    let token_path = Path::new(TOKEN_PATH);
    let pending_path = Path::new(PENDING_PATH);

    if let Err(error) = storage::remove_tokens(token_path) {
        eprintln!("Logout failed: {error}");
        process::exit(1);
    }

    if let Err(error) = pending::remove(pending_path) {
        eprintln!("Logout failed: {error}");
        process::exit(1);
    }

    println!("Local authentication data removed.");
    println!("Note: This does not revoke tokens on the remote server.");
}
use firefoxvpn_openwrt::auth::flow::{AuthFlow, AuthStep};

fn login() {
    println!("Firefox Account Login");
    println!("---------------------");

    let email = match prompt_line("Email: ") {
        Ok(value) => value,
        Err(error) => {
            eprintln!("Input error: {error}");
            process::exit(1);
        }
    };

    let password = match rpassword::prompt_password("Password: ") {
        Ok(value) => value,
        Err(error) => {
            eprintln!("Password input error: {error}");
            process::exit(1);
        }
    };

    let result = AuthFlow::start(email.trim(), &password, TOKEN_PATH, PENDING_PATH);

    // Drop the password string as soon as the login request returns.
    drop(password);

    match result {
        Ok((flow, step)) => run_auth_flow(flow, step),
        Err(error) => {
            eprintln!("Login failed: {error}");
            process::exit(1);
        }
    }
}

fn resume_login() {
    match AuthFlow::resume(TOKEN_PATH, PENDING_PATH) {
        Ok((flow, step)) => run_auth_flow(flow, step),
        Err(error) => {
            eprintln!("Could not resume login: {error}");
            process::exit(1);
        }
    }
}

fn run_auth_flow(mut flow: AuthFlow, mut step: AuthStep) {
    loop {
        match step {
            AuthStep::Ready => {
                println!();
                println!("Authentication completed.");
                println!("OAuth tokens saved successfully.");
                return;
            }

            AuthStep::AwaitingEmailLink => {
                println!();
                println!("Email verification is required.");
                println!("Open the verification link sent by Firefox.");
                println!("After verification, return here.");

                if let Err(error) = prompt_line("Press Enter to check verification status...") {
                    eprintln!("Input error: {error}");
                    process::exit(1);
                }

                step = match flow.check_status() {
                    Ok(next) => next,
                    Err(error) => {
                        eprintln!("Verification check failed: {error}");
                        process::exit(1);
                    }
                };
            }

            AuthStep::AwaitingEmailCode => {
                let code = match rpassword::prompt_password("Email verification code: ") {
                    Ok(value) => value,
                    Err(error) => {
                        eprintln!("Input error: {error}");
                        process::exit(1);
                    }
                };

                step = match flow.verify_email_code(code.trim()) {
                    Ok(next) => next,
                    Err(error) => {
                        eprintln!("Email verification failed: {error}");
                        process::exit(1);
                    }
                };
            }

            AuthStep::AwaitingTotpCode => {
                let code = match rpassword::prompt_password("Authenticator code: ") {
                    Ok(value) => value,
                    Err(error) => {
                        eprintln!("Input error: {error}");
                        process::exit(1);
                    }
                };

                step = match flow.verify_totp_code(code.trim()) {
                    Ok(next) => next,
                    Err(error) => {
                        eprintln!("TOTP verification failed: {error}");
                        process::exit(1);
                    }
                };
            }
        }
    }
}

fn prompt_line(message: &str) -> std::io::Result<String> {
    use std::io::{self, Write};

    print!("{message}");
    io::stdout().flush()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;

    Ok(input.trim().to_string())
}

fn refresh_auth() {
    use firefoxvpn_openwrt::auth::{client, storage};

    let token_path = Path::new(TOKEN_PATH);

    let mut tokens = match storage::load_tokens(token_path) {
        Ok(tokens) => tokens,
        Err(error) => {
            eprintln!("Could not load stored tokens: {error}");
            process::exit(1);
        }
    };

    match client::refresh_token(&mut tokens) {
        Ok(()) => {
            if let Err(error) = storage::save_tokens(token_path, &tokens) {
                eprintln!("Could not save refreshed tokens: {error}");
                process::exit(1);
            }

            println!("OAuth access token refreshed successfully.");
        }
        Err(error) => {
            eprintln!("Token refresh failed: {error}");
            process::exit(1);
        }
    }
}

fn ensure_auth() {
    use firefoxvpn_openwrt::auth::client;

    let token_path = Path::new(TOKEN_PATH);

    match client::load_valid_tokens(token_path) {
        Ok(tokens) => {
            println!("Firefox Account authentication: Ready");
            println!("Access token: Valid");
            println!("Refresh token: Available");

            // Drop token data when this command finishes.
            drop(tokens);
        }
        Err(error) => {
            eprintln!("Authentication check failed: {error}");
            process::exit(1);
        }
    }
}
