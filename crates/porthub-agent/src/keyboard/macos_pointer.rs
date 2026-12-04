//! Match the original VKeyboard macPointer: counted clicks, single-press drags,
//! and explicit dragged motion while our button is held. No global input hooks.
use anyhow::{anyhow, Result};
use core_graphics::{
    display::CGDisplay,
    event::{CGEvent, CGEventFlags, CGEventTapLocation, CGEventType, CGMouseButton, EventField},
    event_source::{CGEventSource, CGEventSourceStateID},
    geometry::CGPoint,
};
use porthub_components::keyboard::{Button, PointerAction};
use std::time::{Duration, Instant};

pub(super) struct Pointer {
    source: CGEventSource,
    held: Vec<Button>,
    last: Option<(Button, CGPoint, Instant)>,
    clicks: i64,
}
impl Pointer {
    pub fn new() -> Result<Self> {
        Ok(Self { source: CGEventSource::new(CGEventSourceStateID::HIDSystemState)
            .map_err(|_|anyhow!("Cannot create mouse event source"))?, held: Vec::new(), last: None, clicks: 1 })
    }
    fn event(&self, kind: CGEventType, button: Button, point: CGPoint, flags: CGEventFlags, clicks: i64) -> Result<CGEvent> {
        let button = match button { Button::Left=>CGMouseButton::Left, Button::Right=>CGMouseButton::Right, Button::Middle=>CGMouseButton::Center };
        let event=CGEvent::new_mouse_event(self.source.clone(),kind,point,button)
            .map_err(|_|anyhow!("Cannot create mouse event"))?;
        event.set_flags(flags);
        event.set_integer_value_field(EventField::MOUSE_EVENT_CLICK_STATE,clicks);
        Ok(event)
    }
    // Build without posting, so native tests can inspect real CoreGraphics
    // event types/click state without taking control of the test machine.
    fn events(&mut self, action: PointerAction, dx: i32, dy: i32, button: Button, point: CGPoint, flags: CGEventFlags) -> Result<Vec<CGEvent>> {
        let (down,up)=match button {
            Button::Left=>(CGEventType::LeftMouseDown,CGEventType::LeftMouseUp),
            Button::Right=>(CGEventType::RightMouseDown,CGEventType::RightMouseUp),
            Button::Middle=>(CGEventType::OtherMouseDown,CGEventType::OtherMouseUp),
        };
        match action {
            PointerAction::Click | PointerAction::Press => {
                let now=Instant::now();
                let consecutive=action==PointerAction::Click&&self.last.is_some_and(|(b,p,t)|b==button&&now.duration_since(t)<Duration::from_millis(500)&&(p.x-point.x).abs()<=6.0&&(p.y-point.y).abs()<=6.0);
                let clicks=if consecutive {self.clicks.saturating_add(1)} else {1};
                let press=self.event(down,button,point,flags,clicks)?;
                let mut events=vec![press];
                if action==PointerAction::Click { events.push(self.event(up,button,point,flags,clicks)?); }
                else if !self.held.contains(&button) {self.held.push(button);}
                self.clicks=clicks;
                // A drag breaks the click sequence, including immediately after lift.
                self.last=if action==PointerAction::Click {Some((button,point,now))} else {None};
                Ok(events)
            }
            PointerAction::Release => {
                let event=self.event(up,button,point,flags,1)?;
                self.held.retain(|held|*held!=button);
                Ok(vec![event])
            }
            PointerAction::Move => {
                let button=self.held.last().copied().unwrap_or(Button::Left);
                let kind=match self.held.last() {
                    Some(Button::Left)=>CGEventType::LeftMouseDragged,
                    Some(Button::Right)=>CGEventType::RightMouseDragged,
                    Some(Button::Middle)=>CGEventType::OtherMouseDragged,
                    None=>CGEventType::MouseMoved,
                };
                let event=self.event(kind,button,point,flags,1)?;
                event.set_integer_value_field(EventField::MOUSE_EVENT_DELTA_X,dx.into());
                event.set_integer_value_field(EventField::MOUSE_EVENT_DELTA_Y,dy.into());
                Ok(vec![event])
            }
            PointerAction::Scroll => unreachable!("scroll uses the existing native wheel implementation"),
        }
    }
    pub fn execute(&mut self, action: PointerAction, dx: i32, dy: i32, button: Button) -> Result<()> {
        let current=CGEvent::new(self.source.clone()).map_err(|_|anyhow!("Cannot read cursor position"))?;
        let from=current.location();
        let point=if action==PointerAction::Move {on_screen(CGPoint::new(from.x+f64::from(dx),from.y+f64::from(dy)),from)} else {from};
        for event in self.events(action,dx,dy,button,point,current.get_flags())? {event.post(CGEventTapLocation::HID);}
        Ok(())
    }
}
fn on_screen(to: CGPoint, from: CGPoint) -> CGPoint {
    if CGDisplay::display_count_with_point(to).is_ok_and(|n|n>0) {return to;}
    let Ok((displays,count))=CGDisplay::displays_with_point(from,1) else {return from;};
    if count==0 {return from;}
    let bounds=CGDisplay::new(displays[0]).bounds();
    CGPoint::new(to.x.clamp(bounds.origin.x,bounds.origin.x+bounds.size.width-1.0),to.y.clamp(bounds.origin.y,bounds.origin.y+bounds.size.height-1.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clicks_and_window_drags_have_distinct_native_semantics() -> Result<()> {
        let mut pointer=Pointer::new()?;
        let at=CGPoint::new(100.0,100.0);let flags=CGEventFlags::empty();
        for count in [1,2] {
            let events=pointer.events(PointerAction::Click,0,0,Button::Left,at,flags)?;
            assert_eq!(events.len(),2);
            assert!(events.iter().all(|e|e.get_integer_value_field(EventField::MOUSE_EVENT_CLICK_STATE)==count));
        }
        let press=pointer.events(PointerAction::Press,0,0,Button::Left,at,flags)?;
        assert_eq!(press[0].get_integer_value_field(EventField::MOUSE_EVENT_CLICK_STATE),1,"title-bar drag must never become a double-click zoom");
        let motion=pointer.events(PointerAction::Move,12,3,Button::Left,at,flags)?;
        assert_eq!(motion[0].get_type() as u32,CGEventType::LeftMouseDragged as u32);
        assert_eq!(motion[0].get_integer_value_field(EventField::MOUSE_EVENT_DELTA_X),12);
        pointer.events(PointerAction::Release,0,0,Button::Left,at,flags)?;
        assert_eq!(pointer.events(PointerAction::Move,5,0,Button::Left,at,flags)?[0].get_type() as u32,CGEventType::MouseMoved as u32);
        assert_eq!(pointer.events(PointerAction::Click,0,0,Button::Left,at,flags)?[0].get_integer_value_field(EventField::MOUSE_EVENT_CLICK_STATE),1);
        let far=CGPoint::new(300.0,300.0);
        assert_eq!(pointer.events(PointerAction::Click,0,0,Button::Left,far,flags)?[0].get_integer_value_field(EventField::MOUSE_EVENT_CLICK_STATE),1);
        Ok(())
    }
    #[test]
    fn releasing_one_button_keeps_the_other_drag_and_modifiers() -> Result<()> {
        let mut p=Pointer::new()?;let at=CGPoint::new(100.0,100.0);let flags=CGEventFlags::CGEventFlagShift;
        p.events(PointerAction::Press,0,0,Button::Left,at,flags)?;
        p.events(PointerAction::Press,0,0,Button::Right,at,flags)?;
        let movement=p.events(PointerAction::Move,1,1,Button::Left,at,flags)?;
        assert_eq!(movement[0].get_type() as u32,CGEventType::RightMouseDragged as u32);
        assert!(movement[0].get_flags().contains(flags));
        p.events(PointerAction::Release,0,0,Button::Right,at,flags)?;
        assert_eq!(p.events(PointerAction::Move,1,1,Button::Left,at,flags)?[0].get_type() as u32,CGEventType::LeftMouseDragged as u32);
        Ok(())
    }
}
