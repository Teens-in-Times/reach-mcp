# Microsoft ConPTY redistributable

Windows portable packages include `conpty.dll` and `x64/OpenConsole.exe` from
Microsoft.Windows.Console.ConPTY 1.25.260930003, published by Microsoft.Terminal:
https://www.nuget.org/packages/Microsoft.Windows.Console.ConPTY/1.25.260930003

Copyright (c) Microsoft Corporation.

MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

# V8 & ICU Data

Reach embeds the V8 JavaScript engine via the `v8` crate (`denoland/rusty_v8`, MIT;
upstream V8 by Google Inc., BSD-3-Clause) and `deno_core_icudata` (MIT / Unicode License).

# Design Attribution

Reach's Code Mode runtime architecture (fresh per-cell V8 ES module isolates,
`tools.*` async dispatch, `// @exec:` pragma, `store()`/`load()` session state,
`yield_control()`/`Wait` cell lifecycle, `as_settled`/`stream_settled`, and
TypeScript tool declaration rendering) is inspired by `openai/codex`
(`codex-rs/code-mode*`, Apache-2.0): https://github.com/openai/codex

# Other Dependencies

Rust dependencies retain their respective licenses as declared by Cargo.lock
and their published crate metadata. The bundled runtime is separate from the
Reach Rust executable; Reach does not require Python or Node at runtime.
