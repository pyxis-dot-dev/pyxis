// Hides the extra console window that Windows would otherwise open.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    pyxis_app_lib::run();
}
