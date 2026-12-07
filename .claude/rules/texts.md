# Texts: interface, documentation, messages

## Interface

- An interface text tells the user what they see and what they can do. Nothing else.
- Never put into the interface how something is implemented (format, protocol, API version, compatibility), what changed, was added or fixed and why ("now", "new", "the same as in version 1"), or references to the task, the discussion or the development process. The history of changes belongs in commits, pull requests and the changelog.
- Example:
  - wrong: «Формат той самий, що в API X (версія 1), тож той самий віджет поштового клієнта чи табло працює з обома»;
  - right: no text at all; if the user really needs to know: «Працює з віджетом поштового клієнта й табло».
- No names of internal components or third-party systems in end-user texts, unless the user connects that system personally and must recognise it.
- Short, calm, concrete. One line under a field; details behind a help link when needed.
- No user-visible string in code: every text goes through the translation catalogue, and all supported languages ship together.

## Language and documentation

- Correct literary language, no slang. English: plain English.
- Ukrainian: established Ukrainian technical terms. No anglicisms, transliterations or English words where a Ukrainian term exists. Latin script only for brand and product names, protocols, standards, abbreviations (API, PIN, VPN) and `code`.
- Terms follow the project glossary; a new term is added there before it is used.
- Documentation is impersonal and factual, without personal data or real company names, domains or addresses. It describes the current state, not the history of the discussion, and gives no dependency version numbers: versions live in lock files.
