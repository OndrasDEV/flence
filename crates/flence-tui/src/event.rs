//! Translates raw crossterm events into the semantic events screens consume.

use std::time::{Duration, Instant};

use ratatui::crossterm::event::{Event, KeyEvent, KeyEventKind, MouseButton, MouseEventKind};

const DOUBLE_CLICK_WINDOW: Duration = Duration::from_millis(400);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InputEvent {
    Key(KeyEvent),
    Paste(String),
    Click { x: u16, y: u16 },
    DoubleClick { x: u16, y: u16 },
    ScrollUp { x: u16, y: u16 },
    ScrollDown { x: u16, y: u16 },
    Resize,
}

#[derive(Debug, Default)]
pub struct EventReader {
    last_click: Option<(Instant, u16, u16)>,
}

impl EventReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn translate(&mut self, event: Event, now: Instant) -> Option<InputEvent> {
        match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => Some(InputEvent::Key(key)),
            Event::Paste(text) => Some(InputEvent::Paste(text)),
            Event::Resize(_, _) => Some(InputEvent::Resize),
            Event::Mouse(mouse) => match mouse.kind {
                MouseEventKind::Down(MouseButton::Left) => {
                    let (x, y) = (mouse.column, mouse.row);
                    let double = self.last_click.is_some_and(|(at, last_x, last_y)| {
                        last_x == x && last_y == y && now.duration_since(at) <= DOUBLE_CLICK_WINDOW
                    });
                    self.last_click = if double { None } else { Some((now, x, y)) };
                    Some(if double {
                        InputEvent::DoubleClick { x, y }
                    } else {
                        InputEvent::Click { x, y }
                    })
                }
                MouseEventKind::ScrollUp => Some(InputEvent::ScrollUp {
                    x: mouse.column,
                    y: mouse.row,
                }),
                MouseEventKind::ScrollDown => Some(InputEvent::ScrollDown {
                    x: mouse.column,
                    y: mouse.row,
                }),
                _ => None,
            },
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::{
        Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent,
        MouseEventKind,
    };
    use std::time::{Duration, Instant};

    fn click(x: u16, y: u16) -> Event {
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        })
    }

    #[test]
    fn key_presses_pass_and_releases_are_dropped() {
        let mut reader = EventReader::new();
        let now = Instant::now();
        let press = KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE);
        assert_eq!(
            reader.translate(Event::Key(press), now),
            Some(InputEvent::Key(press))
        );
        let mut release = KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE);
        release.kind = KeyEventKind::Release;
        assert_eq!(reader.translate(Event::Key(release), now), None);
    }

    #[test]
    fn same_spot_second_click_within_window_is_a_double_click() {
        let mut reader = EventReader::new();
        let start = Instant::now();
        assert_eq!(
            reader.translate(click(3, 4), start),
            Some(InputEvent::Click { x: 3, y: 4 })
        );
        assert_eq!(
            reader.translate(click(3, 4), start + Duration::from_millis(200)),
            Some(InputEvent::DoubleClick { x: 3, y: 4 })
        );
        // A third click starts a fresh single click.
        assert_eq!(
            reader.translate(click(3, 4), start + Duration::from_millis(300)),
            Some(InputEvent::Click { x: 3, y: 4 })
        );
    }

    #[test]
    fn distant_or_late_clicks_stay_single() {
        let mut reader = EventReader::new();
        let start = Instant::now();
        reader.translate(click(3, 4), start);
        assert_eq!(
            reader.translate(click(9, 4), start + Duration::from_millis(100)),
            Some(InputEvent::Click { x: 9, y: 4 })
        );
        reader.translate(click(9, 4), start + Duration::from_millis(200));
        assert_eq!(
            reader.translate(click(9, 4), start + Duration::from_secs(2)),
            Some(InputEvent::Click { x: 9, y: 4 })
        );
    }

    #[test]
    fn scroll_paste_and_resize_translate() {
        let mut reader = EventReader::new();
        let now = Instant::now();
        let scroll = Event::Mouse(MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 1,
            row: 2,
            modifiers: KeyModifiers::NONE,
        });
        assert_eq!(
            reader.translate(scroll, now),
            Some(InputEvent::ScrollDown { x: 1, y: 2 })
        );
        assert_eq!(
            reader.translate(Event::Paste("abc".into()), now),
            Some(InputEvent::Paste("abc".into()))
        );
        assert_eq!(
            reader.translate(Event::Resize(80, 24), now),
            Some(InputEvent::Resize)
        );
    }
}
