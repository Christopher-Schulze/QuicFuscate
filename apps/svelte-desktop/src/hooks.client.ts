import { createErrorReporter, installWindowErrorReporting } from "@quicfuscate/error-reporting";
import { PUBLIC_SENTRY_DSN } from "$app/env/public";

const reporter = createErrorReporter({
  dsn: PUBLIC_SENTRY_DSN,
  environment: "desktop",
});

installWindowErrorReporting(reporter);

export function reportDesktopError(error: unknown, context?: Record<string, string>): void {
  reporter.capture(error, context);
}
