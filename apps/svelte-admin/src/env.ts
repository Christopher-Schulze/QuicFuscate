import { defineEnvVars } from "@sveltejs/kit/env";

// SvelteKit 3 exposes only declared variables through `$app/env/public`.
export const variables = defineEnvVars({
  PUBLIC_SENTRY_DSN: {
    public: true,
    description: "Optional Sentry DSN for client error reporting; reporting stays off when unset.",
    schema: (value) => value,
  },
});
