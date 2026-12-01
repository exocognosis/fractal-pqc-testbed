//! Runs the Section-6 cryptanalysis suite and writes the closure report.
//! `cargo run --release --bin cryptanalysis`.

use fractal_pqc_testbed::cryptanalysis::parameter_sweep::full_report;
use std::io::Write;

fn main() -> std::io::Result<()> {
    eprintln!("running Section-6 cryptanalysis (deterministic, seeded)…");
    let (md, js) = full_report();
    std::fs::create_dir_all("reports")?;
    std::fs::File::create("reports/section6_closure_report.md")?.write_all(md.as_bytes())?;
    std::fs::File::create("reports/section6_closure_report.json")?.write_all(js.as_bytes())?;
    println!("{md}");
    eprintln!("wrote reports/section6_closure_report.{{md,json}}");
    Ok(())
}
