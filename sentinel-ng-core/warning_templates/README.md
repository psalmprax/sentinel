# Customer warning templates

One JSON file per language, named by language code: `en.json`, `pcm.json` (Nigerian Pidgin), `yo.json`
(Yoruba), `ha.json` (Hausa), `ig.json` (Igbo). Set `WARNING_TEMPLATES_DIR` to this folder.

Each file is a list in the same shape as `en.json`. Keep the `code`, `when`, `all` and `severity` values
identical and translate `title`, `message`, `confirm_label` and `cancel_label`. Set `"language"` to the code.

Only English ships with SentinelNG. Warnings are read by people under pressure from a fraudster, so
have each translation written by a native speaker and tested with customers before it goes live. Watch
`warnings.by_code.*.proceed_rate` on the overview API afterwards: a warning most people click through
needs rewording.

The customer's language is taken from their payment settings (`language`), then from the session SDK
(`navigator.language`), then English.
