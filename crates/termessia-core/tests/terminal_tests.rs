use termessia_core::{
    KeyModifiers, RgbColor, TerminalEmulator, TerminalKey, TerminalNotification,
};

#[test]
fn terminal_renders_text_ansi_colors_truecolor_and_attributes() {
    let mut term = TerminalEmulator::new(40, 10);

    // Normal text, 24-bit TrueColor fg, 256-color bg, bold + underline + inverse
    let seq = concat!(
        "Hello Termessia\r\n",
        "\x1b[38;2;255;128;64mRGB\x1b[0m ",
        "\x1b[48;5;236mG\x1b[0m ",
        "\x1b[1;4mBU\x1b[0m ",
        "\x1b[7mINV\x1b[0m",
    );
    let _ = term.feed_bytes(seq.as_bytes());
    let snap = term.snapshot();

    assert_eq!(snap.row_text(0), "Hello Termessia");
    assert_eq!(snap.row_text(1), "RGB G BU INV");

    // Verify TrueColor cell at row 1, col 0 ('R')
    let r_cell = snap.cell(1, 0).expect("cell (1,0)");
    assert_eq!(r_cell.ch, 'R');
    assert_eq!(r_cell.fg, RgbColor::new(255, 128, 64));

    // Verify 256-color grayscale index 236 (8 + (236-232)*10 = 48) at row 1, col 4 ('G')
    let g_cell = snap.cell(1, 4).expect("cell (1,4)");
    assert_eq!(g_cell.ch, 'G');
    assert_eq!(g_cell.bg, RgbColor::new(48, 48, 48));

    // Verify Bold + Underline at row 1, col 6 ('B')
    let b_cell = snap.cell(1, 6).expect("cell (1,6)");
    assert_eq!(b_cell.ch, 'B');
    assert!(b_cell.bold);
    assert!(b_cell.underline);

    // Verify Inverse swaps fg/bg at row 1, col 9 ('I')
    let inv_cell = snap.cell(1, 9).expect("cell (1,9)");
    assert_eq!(inv_cell.ch, 'I');
    assert_eq!(inv_cell.fg, term.palette().background);
    assert_eq!(inv_cell.bg, term.palette().foreground);
}

#[test]
fn terminal_tracks_osc_title_bell_and_scrollback() {
    let mut term = TerminalEmulator::new(30, 5);

    let notifs = term.feed_bytes(b"\x1b]2;deploy@prod\x07\x07");
    assert!(notifs.contains(&TerminalNotification::TitleChanged("deploy@prod".into())));
    assert!(notifs.contains(&TerminalNotification::Bell));
    assert_eq!(term.title(), Some("deploy@prod"));

    // Push 12 lines into a 5-row viewport so history builds up
    for i in 1..=12 {
        let line = format!("Line {i:02}\r\n");
        let _ = term.feed_bytes(line.as_bytes());
    }

    let bottom = term.snapshot();
    assert_eq!(bottom.display_offset, 0);
    assert!(bottom.history_size >= 7);
    assert!(bottom.visible_text().contains("Line 12"));

    // Scroll up into history
    term.scroll_display(6);
    let scrolled = term.snapshot();
    assert!(scrolled.display_offset > 0);
    assert!(scrolled.visible_text().contains("Line 03") || scrolled.visible_text().contains("Line 04"));

    // Jump back to bottom
    term.scroll_to_bottom();
    assert_eq!(term.snapshot().display_offset, 0);
}

#[test]
fn terminal_key_encoding_modes_and_bracketed_paste() {
    let mut term = TerminalEmulator::new(80, 24);
    let none = KeyModifiers::default();
    let ctrl = KeyModifiers {
        ctrl: true,
        alt: false,
        shift: false,
    };
    let shift = KeyModifiers {
        ctrl: false,
        alt: false,
        shift: true,
    };

    // Normal cursor mode
    assert_eq!(term.encode_key(TerminalKey::Up, none), Some(b"\x1b[A".to_vec()));
    assert_eq!(term.encode_key(TerminalKey::Char('c'), ctrl), Some(vec![0x03]));
    assert_eq!(term.encode_key(TerminalKey::Char('d'), ctrl), Some(vec![0x04]));
    assert_eq!(term.encode_key(TerminalKey::Tab, shift), Some(b"\x1b[Z".to_vec()));
    assert_eq!(term.encode_key(TerminalKey::F(1), none), Some(b"\x1bOP".to_vec()));
    assert_eq!(term.encode_key(TerminalKey::F(5), none), Some(b"\x1b[15~".to_vec()));

    // Enable Application Cursor Keys (DECCKM: CSI ? 1 h)
    let _ = term.feed_bytes(b"\x1b[?1h");
    assert!(term.snapshot().app_cursor_mode);
    assert_eq!(term.encode_key(TerminalKey::Up, none), Some(b"\x1bOA".to_vec()));

    // Normal paste vs bracketed paste (CSI ? 2004 h)
    assert_eq!(term.encode_paste("ls\nwhoami"), b"ls\rwhoami".to_vec());
    let _ = term.feed_bytes(b"\x1b[?2004h");
    assert!(term.snapshot().bracketed_paste);
    assert_eq!(
        term.encode_paste("ls\nwhoami"),
        b"\x1b[200~ls\rwhoami\x1b[201~".to_vec()
    );
}

#[test]
fn terminal_resize_and_selection_extraction() {
    let mut term = TerminalEmulator::new(20, 4);
    let _ = term.feed_bytes(b"Alpha Beta\r\nGamma Delta");

    let snap = term.snapshot();
    assert_eq!(snap.text_in_range((0, 6), (1, 4)), "Beta\nGamma");

    assert!(term.resize(40, 10));
    assert!(!term.resize(40, 10)); // idempotent when unchanged
    assert_eq!(term.size().cols, 40);
    assert_eq!(term.size().rows, 10);
}
