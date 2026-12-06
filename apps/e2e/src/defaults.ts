/** Ports and origin shared by the stack's entry point and the Playwright spec. */
export const DEFAULT_API_PORT = 3001;
export const DEFAULT_TARGET_PORT = 3102;
/**
 * `localhost`, not 127.0.0.1: the dashboard's middleware builds its sign-in
 * redirect from Next's own idea of the URL, which is `localhost` under
 * `next start`, and the session cookie only follows the same host.
 */
export const DEFAULT_WEB_ORIGIN = "http://localhost:3000";
