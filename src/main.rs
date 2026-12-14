use firefoxvpn_openwrt::{config, settings};
use std::{env, path::Path, process};

const CONFIG_PATH: &str = "/etc/firefoxvpn/config.toml";
const TOKEN_PATH: &str = "/etc/firefoxvpn/tokens.json";
const PENDING_PATH: &str = "/etc/firefoxvpn/pending.json";

fn main() {
    firefoxvpn_openwrt::logger::init();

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
            let country_code = env::args()
                .nth(2)
                .unwrap_or_else(|| "REC".to_string())
                .to_uppercase();

            if country_code != "REC"
                && (country_code.len() != 2
                    || !country_code.chars().all(|c| c.is_ascii_alphabetic()))
            {
                eprintln!(
                    "Invalid location. Use a two-letter country code, e.g. DE, US, or omit it for Recommended"
                );
                process::exit(1);
            }

            if country_code == "REC" {
                log::info!("Using the recommended server location");
            }

            if let Err(error) = firefoxvpn_openwrt::proxy::start(
                std::path::PathBuf::from(TOKEN_PATH),
                &country_code,
            ) {
                log::error!("SOCKS5 proxy startup failed: {error}");
                process::exit(1);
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
        Some("--auth-daemon") => {
            auth_daemon();
        }
        Some("--serverlist-test") => {
            serverlist_test();
        }
        Some("--auth-manager-check") => {
            auth_manager_check();
        }
        Some("--guardian-connect-test") => {
            guardian_connect_test();
        }
        Some("--guardian-enroll") => {
            guardian_enroll();
        }

        Some("--tun") | Some("--tun-only") => {
            tun_only();
        }

        Some("--proxy-tun-test") => {
            proxy_tun_test();
        }

        Some(other) => {
            eprintln!("Unknown command: {other}. Run --help to see available commands.");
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
    println!("  --serverlist-test <CODE>  Test server list and select a country");
    println!("  --self-check   Check runtime environment");
    println!("  --show-policy  Show routing policy");
    println!("  --enable-kill-switch  Enable Kill Switch");
    println!("  --disable-kill-switch Disable Kill Switch");
    println!("  --guardian-check  Test HTTPS connection to Guardian");
    println!("  --login        Start Firefox Account authentication");
    println!("  --refresh      Refresh OAuth access token");
    println!("  --ensure-auth  Ensure valid OAuth authentication");
    println!("  --auth-daemon  Run continuous OAuth token maintenance");
    println!("  --auth-manager-check  Test in-memory token manager");
    println!("  --resume-login Resume pending authentication");
    println!("  --auth-status  Show Firefox Account authentication status");
    println!("  --guardian-connect-test <CODE>  Test authenticated Fastly CONNECT");
    println!("  --guardian-enroll  Enroll Firefox Account with Guardian");
    println!("  --logout       Remove locally stored authentication data");
    println!("  --proxy [COUNTRY_CODE]  Start SOCKS5-only mode");
    println!("  --tun [COUNTRY_CODE]  Start TUN-only mode (does not open SOCKS5)");
    println!("  --tun-only [COUNTRY_CODE]  Alias for --tun");
    println!("  --proxy-tun-test [COUNTRY_CODE]  Start SOCKS5 and TUN together");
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

fn auth_daemon() {
    use firefoxvpn_openwrt::auth::manager::AuthManager;
    use std::{path::PathBuf, thread, time::Duration};

    log::info!("Firefox Account authentication daemon started");

    let _manager = match AuthManager::start(PathBuf::from(TOKEN_PATH)) {
        Ok(manager) => {
            if let Err(error) = manager.check_access_token() {
                log::error!("Access token check failed: {error}");
                process::exit(1);
            }
            log::info!("Authentication manager started; valid access token is available");
            manager
        }
        Err(error) => {
            log::error!("Failed to start authentication manager: {error}");
            process::exit(1);
        }
    };

    // Keep the main process alive while the manager
    // maintains OAuth tokens in the background.
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

fn auth_manager_check() {
    use firefoxvpn_openwrt::auth::manager::AuthManager;

    let manager = match AuthManager::start(Path::new(TOKEN_PATH).to_path_buf()) {
        Ok(manager) => manager,
        Err(error) => {
            eprintln!("Failed to start AuthManager: {error}");
            process::exit(1);
        }
    };

    match manager.check_access_token() {
        Ok(()) => {
            println!("AuthManager: Ready");
            println!("Access token: Available in memory");
        }
        Err(error) => {
            eprintln!("AuthManager check failed: {error}");
            process::exit(1);
        }
    }
}

fn serverlist_test() {
    let country_code = match env::args().nth(2) {
        Some(code) => code,
        None => {
            eprintln!("Usage: firefoxvpn-openwrt --serverlist-test <COUNTRY_CODE>");
            process::exit(2);
        }
    };

    println!("Mozilla VPN Server List");
    println!("-----------------------");

    let server_list = match firefoxvpn_openwrt::serverlist::client::fetch_server_list() {
        Ok(list) => list,
        Err(error) => {
            eprintln!("Failed to fetch server list: {error}");
            process::exit(1);
        }
    };

    println!("Server list downloaded successfully.");
    println!("Countries found: {}", server_list.data.len());

    let server =
        match firefoxvpn_openwrt::serverlist::client::select_server(&server_list, &country_code) {
            Ok(server) => server,
            Err(error) => {
                eprintln!("Server selection failed: {error}");
                process::exit(1);
            }
        };

    println!();
    println!("Selected server");
    println!("---------------");
    println!("Country code: {country_code}");
    println!("Hostname: {}", server.hostname);
    println!("Port: {}", server.port);
}
fn guardian_connect_test() {
    let country_code = match env::args().nth(2) {
        Some(code) => code,
        None => {
            eprintln!("Usage: firefoxvpn-openwrt --guardian-connect-test <COUNTRY_CODE>");
            process::exit(2);
        }
    };

    if let Err(error) = run_guardian_connect_test(&country_code) {
        eprintln!("Guardian CONNECT test failed: {error}");
        process::exit(1);
    }
}

fn run_guardian_connect_test(country_code: &str) -> Result<(), String> {
    use firefoxvpn_openwrt::{
        auth::manager::AuthManager, guardian::client as guardian_client, proxy::http2,
        serverlist::client as serverlist_client,
    };

    println!("Firefox IP Protection CONNECT Test");
    println!("----------------------------------");

    // 1. Load OAuth credentials and start token maintenance.
    println!("[1/5] Loading Firefox Account credentials...");

    let _auth_manager = AuthManager::start(std::path::PathBuf::from(TOKEN_PATH))?;

    let access_token = _auth_manager.access_token()?;

    println!("OAuth authentication is available.");

    // 2. Verify Guardian access.
    println!("[2/5] Checking Guardian entitlement...");

    let _guardian_status = guardian_client::fetch_status(&access_token)?;

    println!("Guardian status request successful.");

    // 3. Obtain a fresh Guardian Proxy Pass.
    println!("[3/5] Requesting Guardian Proxy Pass...");

    let proxy_pass = guardian_client::fetch_proxy_pass(&access_token)?;

    if proxy_pass.is_expired() {
        return Err("Guardian returned an expired Proxy Pass".to_string());
    }

    println!("Guardian Proxy Pass received.");
    println!("Proxy Pass lifetime: {} seconds", proxy_pass.lifetime_secs);

    // The OAuth access token is no longer needed.
    drop(access_token);

    // 4. Download the server list and select the requested country.
    println!("[4/5] Selecting Fastly server...");

    let server_list = serverlist_client::fetch_server_list()?;

    let selected = serverlist_client::select_server(&server_list, country_code)?;

    println!("Selected country: {}", selected.country_name);
    println!("Server: {}:{}", selected.hostname, selected.port);

    // 5. Perform an authenticated HTTP/2 CONNECT probe.
    println!("[5/5] Sending authenticated HTTP/2 CONNECT...");

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("Failed to create Tokio runtime: {error}"))?;

    let status = runtime.block_on(async {
        let resolved = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::net::lookup_host((selected.hostname.as_str(), selected.port)),
        )
        .await
        .map_err(|_| "Fastly DNS lookup timed out".to_string())?
        .map_err(|error| format!("Fastly DNS lookup failed: {error}"))?;

        let mut proxy_addrs: Vec<std::net::SocketAddr> =
            resolved.filter(std::net::SocketAddr::is_ipv4).collect();

        proxy_addrs.sort_unstable();
        proxy_addrs.dedup();

        let proxy_addr = *proxy_addrs.first().ok_or_else(|| {
            format!(
                "No IPv4 address found for Fastly endpoint {}",
                selected.hostname
            )
        })?;

        println!("Resolved Fastly endpoint: {proxy_addr}");

        http2::probe_connect(
            &selected.hostname,
            proxy_addr,
            "example.com:80",
            &proxy_pass.token,
        )
        .await
    })?;

    if !(200..300).contains(&status) {
        return Err(format!("Fastly rejected CONNECT with HTTP {status}"));
    }

    println!();
    println!("Fastly accepted the CONNECT request.");
    println!("The probe connection was closed.");
    println!("No router traffic has been redirected.");

    Ok(())
}
fn guardian_enroll() {
    use firefoxvpn_openwrt::{auth::manager::AuthManager, guardian::client as guardian_client};

    println!("Firefox IP Protection Enrollment");
    println!("--------------------------------");

    let result = (|| -> Result<(), String> {
        let auth_manager = AuthManager::start(std::path::PathBuf::from(TOKEN_PATH))?;

        let access_token = auth_manager.access_token()?;

        println!("OAuth authentication is available.");
        println!("Submitting enrollment request to Guardian...");

        let entitlement = guardian_client::activate(&access_token)?;

        drop(access_token);

        println!("Guardian enrollment accepted.");
        println!("Limited bandwidth: {}", entitlement.limited_bandwidth);

        Ok(())
    })();

    if let Err(error) = result {
        eprintln!("Guardian enrollment failed: {error}");
        process::exit(1);
    }
}

fn tun_only() {
    let country_code = env::args()
        .nth(2)
        .unwrap_or_else(|| "REC".to_string())
        .to_uppercase();

    if country_code != "REC"
        && (country_code.len() != 2 || !country_code.chars().all(|c| c.is_ascii_alphabetic()))
    {
        eprintln!(
            "Invalid location. Use a two-letter country code, e.g. DE, US, or omit it for Recommended"
        );
        process::exit(2);
    }

    log::info!("Starting TUN-only mode: {country_code}");
    if let Err(error) = firefoxvpn_openwrt::proxy::start_tun_only(
        std::path::PathBuf::from(TOKEN_PATH),
        &country_code,
    ) {
        log::error!("TUN-only startup failed: {error}");
        process::exit(1);
    }
}

fn proxy_tun_test() {
    let country_code = env::args()
        .nth(2)
        .unwrap_or_else(|| "REC".to_string())
        .to_uppercase();

    if country_code != "REC"
        && (country_code.len() != 2 || !country_code.chars().all(|c| c.is_ascii_alphabetic()))
    {
        eprintln!(
            "Invalid location. Use a two-letter country code, e.g. DE, US, or omit it for Recommended"
        );

        process::exit(2);
    }

    log::info!("Starting combined SOCKS5 + TUN mode: {country_code}");

    if let Err(error) = firefoxvpn_openwrt::proxy::start_with_tun(
        std::path::PathBuf::from(TOKEN_PATH),
        &country_code,
    ) {
        log::error!("Combined proxy startup failed: {error}");
        process::exit(1);
    }
}
