use dioxus::prelude::*;

/// Line drawings from Lucide (ISC license), on a 24 by 24 grid.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IconShape {
    Activity,
    Eye,
    EyeOff,
    Gauge,
    LayoutDashboard,
    LogOut,
    Power,
    RotateCw,
    Shield,
    ShieldAlert,
    ShieldCheck,
    TriangleAlert,
    ArrowDownUp,
    Check,
    ChevronDown,
    CircleAlert,
    Clock3,
    Info,
    Lock,
    RefreshCw,
    SlidersHorizontal,
    Terminal,
    X,
    Zap,
}

/// Inner markup and class name of a shape.
const fn drawing(shape: IconShape) -> (&'static str, &'static str) {
    match shape {
        IconShape::Activity => (
            "activity",
            r#"<path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"/>"#,
        ),
        IconShape::Eye => (
            "eye",
            r#"<path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/><circle cx="12" cy="12" r="3"/>"#,
        ),
        IconShape::EyeOff => (
            "eye-off",
            r#"<path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49"/><path d="M14.084 14.158a3 3 0 0 1-4.242-4.242"/><path d="M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143"/><path d="m2 2 20 20"/>"#,
        ),
        IconShape::Gauge => {
            ("gauge", r#"<path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/>"#)
        }
        IconShape::LayoutDashboard => (
            "layout-dashboard",
            r#"<rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/>"#,
        ),
        IconShape::LogOut => (
            "log-out",
            r#"<path d="m16 17 5-5-5-5"/><path d="M21 12H9"/><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/>"#,
        ),
        IconShape::Power => {
            ("power", r#"<path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/>"#)
        }
        IconShape::RotateCw => (
            "rotate-cw",
            r#"<path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/>"#,
        ),
        IconShape::Shield => (
            "shield",
            r#"<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>"#,
        ),
        IconShape::ShieldAlert => (
            "shield-alert",
            r#"<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M12 8v4"/><path d="M12 16h.01"/>"#,
        ),
        IconShape::ShieldCheck => (
            "shield-check",
            r#"<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>"#,
        ),
        IconShape::TriangleAlert => (
            "triangle-alert",
            r#"<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>"#,
        ),
        IconShape::ArrowDownUp => (
            "arrow-down-up",
            r#"<path d="m3 16 4 4 4-4"/><path d="M7 20V4"/><path d="m21 8-4-4-4 4"/><path d="M17 4v16"/>"#,
        ),
        IconShape::Check => ("check", r#"<path d="M20 6 9 17l-5-5"/>"#),
        IconShape::ChevronDown => ("chevron-down", r#"<path d="m6 9 6 6 6-6"/>"#),
        IconShape::CircleAlert => (
            "circle-alert",
            r#"<circle cx="12" cy="12" r="10"/><line x1="12" x2="12" y1="8" y2="12"/><line x1="12" x2="12.01" y1="16" y2="16"/>"#,
        ),
        IconShape::Clock3 => {
            ("clock-3", r#"<circle cx="12" cy="12" r="10"/><path d="M12 6v6h4"/>"#)
        }
        IconShape::Info => (
            "info",
            r#"<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>"#,
        ),
        IconShape::Lock => (
            "lock",
            r#"<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>"#,
        ),
        IconShape::RefreshCw => (
            "refresh-cw",
            r#"<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>"#,
        ),
        IconShape::SlidersHorizontal => (
            "sliders-horizontal",
            r#"<path d="M10 5H3"/><path d="M12 19H3"/><path d="M14 3v4"/><path d="M16 17v4"/><path d="M21 12h-9"/><path d="M21 19h-5"/><path d="M21 5h-7"/><path d="M8 10v4"/><path d="M8 12H3"/>"#,
        ),
        IconShape::Terminal => ("terminal", r#"<path d="M12 19h8"/><path d="m4 17 6-6-6-6"/>"#),
        IconShape::X => ("x", r#"<path d="M18 6 6 18"/><path d="m6 6 12 12"/>"#),
        IconShape::Zap => (
            "zap",
            r#"<path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/>"#,
        ),
    }
}

/// A line icon in the current text color.
#[component]
pub fn Icon(
    shape: IconShape,
    #[props(default)] class: &'static str,
    #[props(default = 2.0)] stroke_width: f64,
) -> Element {
    let (name, markup) = drawing(shape);
    rsx! {
        svg {
            xmlns: "http://www.w3.org/2000/svg",
            width: "24",
            height: "24",
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "{stroke_width}",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            class: "lucide-icon lucide lucide-{name} {class}",
            dangerous_inner_html: markup,
        }
    }
}
