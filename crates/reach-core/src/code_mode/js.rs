//! Built-in JS sandbox helpers assembled from modular source files under `src/code_mode/js/`.

pub(super) const HELPERS_JS: &str = concat!(
    include_str!("js/01_guards.js"),
    "\n",
    include_str!("js/02_inputs.js"),
    "\n",
    include_str!("js/03_format.js"),
    "\n",
    include_str!("js/03_tools.js"),
    "\n",
    include_str!("js/03_ergonomics.js"),
    "\n",
    include_str!("js/04_async.js"),
    "\n",
    include_str!("js/05_base64.js"),
    "\n",
    include_str!("js/06_stdlib.js"),
);
