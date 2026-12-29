export const TIER_1 = [
  "image-alt",
  "button-name",
  "link-name",
  "label",
  "html-has-lang",
  "document-title",
] as const;
export const TIER_2 = ["color-contrast"] as const;
export const IN_SCOPE_RULES: ReadonlySet<string> = new Set([
  ...TIER_1,
  ...TIER_2,
]);
