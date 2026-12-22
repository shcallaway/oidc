/** True for a string with at least one character; narrows away null and undefined. */
export const hasText = (s: string | null | undefined): s is string =>
  s !== null && s !== undefined && s !== "";
