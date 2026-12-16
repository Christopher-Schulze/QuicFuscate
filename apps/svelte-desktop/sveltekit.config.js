import adapter from "@sveltejs/adapter-static";

// SvelteKit 3 reads its options from the `sveltekit(...)` Vite plugin. This
// module is the single owner shared by vite.config.ts and vitest.config.ts.
/** @type {import('@sveltejs/kit/vite').Config} */
const config = {
  adapter: adapter({ fallback: "index.html" }),
  // SvelteKit 3 removed the built-in `$lib` module. The alias keeps the existing
  // import specifiers working for app sources and for the unit tests that live
  // outside this package under scripts/tests/frontend.
  alias: {
    "$lib": "src/lib",
    "$data": "src/data",
  },
};

export default config;
