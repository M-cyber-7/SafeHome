#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod client;
mod shell;
mod sync;

fn main() {
    shell::run();
}
