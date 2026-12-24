//! Icons drawn in the colour of the element that shows them.

use rune::Icon;

pub static EYE: Icon = Icon {
    name: "scimtest-eye",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="M1 8s2.5-4.5 7-4.5S15 8 15 8s-2.5 4.5-7 4.5S1 8 1 8Z"/><circle fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" cx="8" cy="8" r="2"/>"#,
};
pub static USER: Icon = Icon {
    name: "scimtest-user",
    view: 16.0,
    body: r#"<circle fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" cx="8" cy="6" r="2.6"/><path fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" d="M3 14c0-2.4 2.2-4 5-4s5 1.6 5 4"/>"#,
};
pub static USERS: Icon = Icon {
    name: "scimtest-users",
    view: 16.0,
    body: r#"<circle fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" cx="5" cy="6" r="2.2"/><circle fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" cx="11" cy="6" r="1.9"/><path fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" d="M1.5 13c0-2 1.6-3.2 3.5-3.2s3.5 1.2 3.5 3.2M9 13c0-1.4 1-2.4 2.5-2.4s2.5 1 2.5 2.4"/>"#,
};
pub static ENVIRONMENTS: Icon = Icon {
    name: "scimtest-environments",
    view: 16.0,
    body: r#"<rect fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" x="2.5" y="3" width="11" height="10" rx="2"/><path fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" d="M5.5 6h5M5.5 8.5h5"/>"#,
};
pub static EDIT: Icon = Icon {
    name: "scimtest-edit",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="m11.5 2.5 2 2L5 13H3v-2zM10 4l2 2"/>"#,
};
pub static TRASH: Icon = Icon {
    name: "scimtest-trash",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" d="M3 4h10M6 4V2.5h4V4M4.5 4l.6 9h5.8l.6-9M7 6.5v4M9 6.5v4"/>"#,
};
pub static CHEVRON_DOWN: Icon = Icon {
    name: "scimtest-chevron-down",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="m4 6 4 4 4-4"/>"#,
};
pub static CIRCLE_CHECK: Icon = Icon {
    name: "scimtest-circle-check",
    view: 16.0,
    body: r#"<circle fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" cx="8" cy="8" r="5.5"/><path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="m5.6 8.2 1.7 1.7 3.2-3.4"/>"#,
};
pub static CHEVRON_RIGHT: Icon = Icon {
    name: "scimtest-chevron-right",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="m6 4 4 4-4 4"/>"#,
};
pub static SHIELD: Icon = Icon {
    name: "scimtest-shield",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" d="M8 1.5 13 3.5v3.8c0 3.1-2 5.7-5 7.2-3-1.5-5-4.1-5-7.2V3.5z"/><path fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" d="m8.8 4.7-2.6 3h2.2l-1.2 3.6 2.8-4H7.8z"/>"#,
};
pub static PULSE: Icon = Icon {
    name: "scimtest-pulse",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" d="M2 8h3l2-4 2 8 2-4h3"/>"#,
};
pub static GLOBE: Icon = Icon {
    name: "scimtest-globe",
    view: 24.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" d="M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM2 12h20M12 2q-8 10 0 20 8-10 0-20"/>"#,
};

pub static LIFECYCLE: Icon = Icon {
    name: "scimtest-lifecycle",
    view: 16.0,
    body: r#"<circle fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" cx="5" cy="5.5" r="2.2"/><path fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" d="M1.5 13c0-2.1 1.5-3.4 3.5-3.4M9 5h5.5M12 2.5 14.5 5 12 7.5M14.5 11H9M11.5 8.5 9 11l2.5 2.5"/>"#,
};
pub static ID_CARD: Icon = Icon {
    name: "scimtest-id-card",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" d="M2.5 4.5h11v7h-11zM5 7h6M5 9h4"/>"#,
};
pub static SAML_DOC: Icon = Icon {
    name: "scimtest-saml-doc",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" d="M3 2.5h7l3 3v8H3zM9.5 2.5V6H13M5.5 9h5M5.5 11h3.5"/>"#,
};
pub static COPY: Icon = Icon {
    name: "scimtest-copy",
    view: 16.0,
    body: r#"<rect fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" x="6" y="5" width="7" height="8" rx="1.2"/><path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="M3 10.5V4a1 1 0 0 1 1-1h6.5"/>"#,
};
pub static UPDATE_ARROW: Icon = Icon {
    name: "scimtest-update-arrow",
    view: 16.0,
    body: r#"<circle fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" cx="8" cy="8" r="6.2"/><path fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" d="M8 4.8v5.4M5.6 8 8 10.4 10.4 8"/>"#,
};
pub static CLOSE: Icon = Icon {
    name: "scimtest-close",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" d="m4.5 4.5 7 7M11.5 4.5l-7 7"/>"#,
};
pub static MENU: Icon = Icon {
    name: "scimtest-menu",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" d="M2.5 4.5h11M2.5 8h11M2.5 11.5h11"/>"#,
};
pub static SETTINGS: Icon = Icon {
    name: "scimtest-settings",
    view: 24.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" d="M10 2h4l.8 2.5 2 .9 2.5-1 2 3.6-2 2v4l2 2-2 3.6-2.5-1-2 .9L14 22h-4l-.8-2.5-2-.9-2.5 1-2-3.6 2-2v-4l-2-2 2-3.6 2.5 1 2-.9Zm6 10a4 4 0 1 1-8 0 4 4 0 1 1 8 0Z"/>"#,
};

pub static SEARCH: Icon = Icon {
    name: "scimtest-search",
    view: 24.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" d="M18 10a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0Zm-2 5 5 6"/>"#,
};

pub static SLIDERS: Icon = Icon {
    name: "scimtest-sliders",
    view: 24.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" d="M3 7h4m4 0h10M3 17h10m4 0h4M11 7a2 2 0 1 1-4 0 2 2 0 1 1 4 0Zm6 10a2 2 0 1 1-4 0 2 2 0 1 1 4 0Z"/>"#,
};

pub static FOLDER: Icon = Icon {
    name: "scimtest-folder",
    view: 24.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" d="M2 5q0-1 2-1h6l2 3h8q2 0 2 2v9q0 2-2 2H4q-2 0-2-2Z"/>"#,
};

pub static KEY: Icon = Icon {
    name: "scimtest-key",
    view: 24.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" d="M21 8a5 5 0 0 1-6.6 4.7L12 15H9v3H6v3H3v-4l8.3-8.3A5 5 0 1 1 21 8Zm-4-1h.1"/>"#,
};

pub static FLASK: Icon = Icon {
    name: "scimtest-flask",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="M6 2h4M6.5 2v4.2L3.2 12a1.4 1.4 0 0 0 1.2 2h7.2a1.4 1.4 0 0 0 1.2-2L9.5 6.2V2M5 10h6"/>"#,
};
pub static PAUSE_CIRCLE: Icon = Icon {
    name: "scimtest-pause-circle",
    view: 16.0,
    body: r#"<circle fill="none" stroke="currentColor" stroke-width="1.5" cx="8" cy="8" r="6"/><path fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" d="M6.4 5.5v5M9.6 5.5v5"/>"#,
};
pub static SERVER: Icon = Icon {
    name: "scimtest-server",
    view: 16.0,
    body: r#"<rect fill="none" stroke="currentColor" stroke-width="1.5" x="2.2" y="2.5" width="11.6" height="4.5" rx="1.2"/><rect fill="none" stroke="currentColor" stroke-width="1.5" x="2.2" y="9" width="11.6" height="4.5" rx="1.2"/><circle fill="currentColor" cx="4.8" cy="4.75" r="0.8"/><circle fill="currentColor" cx="4.8" cy="11.25" r="0.8"/>"#,
};
pub static ARROWS_REVERSE: Icon = Icon {
    name: "scimtest-arrows-reverse",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="M3 5.5h10M10.5 3 13 5.5 10.5 8M13 10.5H3M5.5 8 3 10.5 5.5 13"/>"#,
};
pub static LAYERS: Icon = Icon {
    name: "scimtest-layers",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="M8 2 2 5.2 8 8.4l6-3.2L8 2ZM2 8.2 8 11.4l6-3.2M2 11.2 8 14.4l6-3.2"/>"#,
};
pub static TREE_BRANCH: Icon = Icon {
    name: "scimtest-tree-branch",
    view: 16.0,
    body: r#"<circle fill="none" stroke="currentColor" stroke-width="1.5" cx="4" cy="3.5" r="1.5"/><circle fill="none" stroke="currentColor" stroke-width="1.5" cx="12" cy="8" r="1.5"/><circle fill="none" stroke="currentColor" stroke-width="1.5" cx="12" cy="12.5" r="1.5"/><path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" d="M4 5v7.5h6.5M4 8h6.5"/>"#,
};
pub static CHECK_SHIELD: Icon = Icon {
    name: "scimtest-check-shield",
    view: 16.0,
    body: r#"<path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="M8 1.5 13.5 3.6v4c0 3.2-2.2 5.6-5.5 6.9-3.3-1.3-5.5-3.7-5.5-6.9v-4L8 1.5Z"/><path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="m5.5 8 1.8 1.8 3.4-3.6"/>"#,
};
pub static ROBOT: Icon = Icon {
    name: "scimtest-robot",
    view: 16.0,
    body: r#"<rect fill="none" stroke="currentColor" stroke-width="1.5" x="2.5" y="4.5" width="11" height="8.5" rx="2"/><path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" d="M8 2v2.5M6 10h4"/><circle fill="currentColor" cx="5.8" cy="7.8" r="0.9"/><circle fill="currentColor" cx="10.2" cy="7.8" r="0.9"/>"#,
};
pub static GITHUB: Icon = Icon {
    name: "scimtest-github",
    view: 24.0,
    body: r#"<path fill="currentColor" d="M12 .7a11.5 11.5 0 0 0-3.64 22.42c.58.1.79-.25.79-.56v-2.22c-3.22.7-3.9-1.37-3.9-1.37-.52-1.34-1.28-1.7-1.28-1.7-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.57-.3-5.27-1.29-5.27-5.69 0-1.26.45-2.28 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.16 1.18A10.96 10.96 0 0 1 12 6.13c.98 0 1.95.13 2.87.39 2.2-1.49 3.16-1.18 3.16-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.83 1.19 3.09 0 4.42-2.71 5.39-5.29 5.68.42.36.79 1.07.79 2.16v3.24c0 .31.21.67.8.56A11.5 11.5 0 0 0 12 .7Z"/>"#,
};
pub static PREVIEW_LIGHT: Icon = Icon {
    name: "scimtest-preview-light",
    view: 56.0,
    body: r##"<rect x="2" y="9" width="52" height="38" rx="6" fill="#fbf6ee" stroke="#000000" stroke-opacity="0.14" stroke-width="1"/><circle cx="8" cy="14.5" r="1.6" fill="#ff5f57"/><circle cx="13" cy="14.5" r="1.6" fill="#febc2e"/><circle cx="18" cy="14.5" r="1.6" fill="#28c840"/><rect x="5" y="19" width="46" height="10" rx="2.5" fill="#f1e8da" stroke="#000000" stroke-opacity="0.08" stroke-width="0.75"/><rect x="5" y="31.5" width="22" height="12.5" rx="2.5" fill="#f1e8da" stroke="#000000" stroke-opacity="0.08" stroke-width="0.75"/><rect x="29" y="31.5" width="22" height="12.5" rx="2.5" fill="#e8dfd0" stroke="#000000" stroke-opacity="0.08" stroke-width="0.75"/>"##,
};
pub static PREVIEW_DARK: Icon = Icon {
    name: "scimtest-preview-dark",
    view: 56.0,
    body: r##"<rect x="2" y="9" width="52" height="38" rx="6" fill="#1c1c1e" stroke="#ffffff" stroke-opacity="0.16" stroke-width="1"/><circle cx="8" cy="14.5" r="1.6" fill="#ff5f57"/><circle cx="13" cy="14.5" r="1.6" fill="#febc2e"/><circle cx="18" cy="14.5" r="1.6" fill="#28c840"/><rect x="5" y="19" width="46" height="10" rx="2.5" fill="#2c2c2e" stroke="#ffffff" stroke-opacity="0.10" stroke-width="0.75"/><rect x="5" y="31.5" width="22" height="12.5" rx="2.5" fill="#2c2c2e" stroke="#ffffff" stroke-opacity="0.10" stroke-width="0.75"/><rect x="29" y="31.5" width="22" height="12.5" rx="2.5" fill="#252528" stroke="#ffffff" stroke-opacity="0.10" stroke-width="0.75"/>"##,
};
pub static PREVIEW_AUTO: Icon = Icon {
    name: "scimtest-preview-auto",
    view: 56.0,
    body: r##"<defs><clipPath id="scimtest-auto-dark"><polygon points="33,9 54,9 54,47 23,47"/></clipPath></defs><rect x="2" y="9" width="52" height="38" rx="6" fill="#fbf6ee" stroke="#000000" stroke-opacity="0.14" stroke-width="1"/><rect x="5" y="19" width="46" height="10" rx="2.5" fill="#f1e8da" stroke="#000000" stroke-opacity="0.08" stroke-width="0.75"/><rect x="5" y="31.5" width="22" height="12.5" rx="2.5" fill="#f1e8da" stroke="#000000" stroke-opacity="0.08" stroke-width="0.75"/><rect x="29" y="31.5" width="22" height="12.5" rx="2.5" fill="#e8dfd0" stroke="#000000" stroke-opacity="0.08" stroke-width="0.75"/><g clip-path="url(#scimtest-auto-dark)"><rect x="2" y="9" width="52" height="38" rx="6" fill="#1c1c1e" stroke="#ffffff" stroke-opacity="0.16" stroke-width="1"/><rect x="5" y="19" width="46" height="10" rx="2.5" fill="#2c2c2e" stroke="#ffffff" stroke-opacity="0.10" stroke-width="0.75"/><rect x="5" y="31.5" width="22" height="12.5" rx="2.5" fill="#2c2c2e" stroke="#ffffff" stroke-opacity="0.10" stroke-width="0.75"/><rect x="29" y="31.5" width="22" height="12.5" rx="2.5" fill="#252528" stroke="#ffffff" stroke-opacity="0.10" stroke-width="0.75"/></g><circle cx="8" cy="14.5" r="1.6" fill="#ff5f57"/><circle cx="13" cy="14.5" r="1.6" fill="#febc2e"/><circle cx="18" cy="14.5" r="1.6" fill="#28c840"/>"##,
};
