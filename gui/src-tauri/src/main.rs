#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod client;
mod local;
mod shell;
mod sync;

fn main() {
    shell::run();
}
