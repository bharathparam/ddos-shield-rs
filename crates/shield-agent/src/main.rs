use shield_core::{ShieldConfig, ShieldEngine};
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    let authorized = args.iter().any(|a| a == "--authorize-capture");
    let config_path = args
        .windows(2)
        .find(|w| w[0] == "--config")
        .map(|w| w[1].as_str());

    let cfg = match config_path {
        Some(p) => ShieldConfig::from_file(p).expect("failed to load config"),
        None => ShieldConfig::default(),
    };

    if !authorized {
        eprintln!(
            "shield-agent: raw packet capture requires explicit --authorize-capture flag. Running in config-check mode."
        );
        println!(
            "Loaded config: mode={:?}, workers={}",
            cfg.engine.mode, cfg.engine.workers
        );
        return;
    }

    let engine = ShieldEngine::new(cfg);
    engine.start();
    println!("shield-agent started (health: {:?})", engine.health());
    engine.stop();
}
