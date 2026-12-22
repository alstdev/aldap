# Architecture

Applications are modular from the first commit. Container rules are in `containers.md`, which loads only with container files: read it before planning work on images or compose files.

## Users

- Assume the user is new to the product and has read no documentation. Whatever can be skipped will be skipped, whatever can be broken will be broken, and whatever can be read two ways will be read the wrong way. Each case is a gap in the design, not a user error. This applies to administrators and the owner as well.
- Whatever must happen is done by the system or cannot be bypassed: safe defaults, required steps enforced by the flow and checked on the server, automation instead of reminders. A warning or a note in the documentation alone does not count.
- Every input and action is checked against misuse: empty, invalid or huge values, double clicks and repeated submits, back and refresh, a wrong order of steps, two tabs or two users at once, a lost connection. Each case has defined behaviour and a test. Destructive actions ask for confirmation and can be undone where possible.
- Every text, control and screen has exactly one reading. If a user misreads something or does the wrong thing, fix the text, the flow or the default; never blame the user. Error messages say what happened and what to do next, in the user's words, without codes or jargon.
- A screen offers few choices and one obvious main action. Controls are large enough and within easy reach on a phone.

## Modules

- Default: a modular monolith, one deployable application split into modules. A separate service only for a concrete reason (isolation, scaling, a different owner) and with the owner's approval.
- The core is minimal: sign-in, permissions, settings, audit log, translations and the module registry. Features live in modules.
- A module is one package with a descriptor: name, version, the modules it depends on, its permissions, settings, routes, migrations, translations, background jobs and health checks.
- The core finds modules through the registry and never imports them. Adding a module does not change core code. For Python: entry points (`importlib.metadata`) or an explicit list in the configuration. Every module can be switched off. A disabled module's routes, menu items and jobs disappear; the rest keeps working.

## Boundaries

- A module uses another module only through its public interface; internals are never imported. CI checks the boundaries (Python: import-linter contracts).
- A module owns its data: its own tables (a prefix, a separate SQLite file or a schema). No other module reads or writes them directly; cross-module access goes through the module's interface or events.
- External systems sit behind adapters: an interface, an implementation and a fake for tests. Replacing a provider means a new adapter.
- A failure of a module or a dependency does not take down the core; each failure has defined behaviour.
- A module declares its permissions, and the core enforces them. A module that grants access outside the application registers a revocation handler that lock and offboarding call.
- API first: everything the interface does goes through a versioned API (`/api/v1`); the interface is one of its clients.
- Module boundaries are required; abstractions without a second implementation or a stated need are not.
- One source for every limit, retention term, text and permission rule: it is defined in one place and read from there. This does not justify an abstraction ahead of need.
- An existing non-modular project is not rewritten at once: new features are written as modules, and moving old code into modules is a separate agreed stage.

## Changes in other systems

- Every action the product takes in another system (a directory, a router, a mail server) has a dry run that shows exactly what would change, without changing anything. Running it again is safe: what is already done is detected and not repeated, and an interrupted run can be resumed.
- The state before a change is saved and the change can be rolled back from it; each change goes to the audit log with the state before and after (`data.md`). Secret values (passwords, keys, tokens) are the exception: they are never saved or logged, the audit log records only who changed whose secret and when, and a rollback sets a new secret. An irreversible action needs approval by a second authorised person (four eyes), unless the owner decides otherwise for the project.
