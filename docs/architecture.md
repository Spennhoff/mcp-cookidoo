# Architecture

An MCP server (FastMCP) in front of [cookidoo-api](https://github.com/miaucl/cookidoo-api).
Tools validate their input, call one method of `CookidooService`, and turn the result into
short text for the model. Everything that talks to Cookidoo goes through the service.

## Module layout

| Module | Role |
| --- | --- |
| `server.py` | FastMCP app, server instructions, lifespan, CLI (`--transport stdio\|http`), the core recipe tools (search, details, custom recipes), the `create_thermomix_recipe` prompt; registers the tool modules |
| `tools/` | The other tool groups, one module each: `account`, `cooking_history`, `shopping_list`, `meal_plan`, `recipe_collections`, `custom_recipes` (copy, image), `thermomix` (`get_thermomix_modes`) |
| `tools/common.py` | Annotation presets (`READ_ONLY`, `WRITE`, `DESTRUCTIVE`, …), the `@tool` decorator, `service()`, `require_confirm`, ID and list helpers, `one_line` |
| `cookidoo_service.py` | `CookidooSettings` (from the environment), `CookidooService`: login and session, one method per Cookidoo operation, device resolution, the mode catalog |
| `accounts.py` | Several people on one server: `Accounts` (log in, check, open, renew, revoke), the service of one person for one call, renewal of Cookidoo tokens |
| `account_store.py` | The encrypted sign-ins on disk: keys, token rotation, removal |
| `accounts_mode.py` | The mode for several people: settings, tool list (`PeopleTools`), start. Imported only when the mode is on |
| `oauth.py` | Its sign-in: the OAuth server (`SignIns`), the checks around every request (`Gate`, `OpenAccount`) |
| `login_page.py` | The HTML of the login page, its texts and security headers |
| `login_attempts.py` | The limit on failed logins per e-mail address |
| `schemas.py` | Pydantic models of the recipe JSON: `CustomRecipe`, `Step`, the settings per mode |
| `guided.py` | Steps ↔ Cookidoo annotations: writes settings into the step text (en/fr/de) and back (`to_instruction`, `from_raw`) |
| `devices.py` | TM5/TM6/TM7 limits (`MODE_RULES`), `check_steps`, `ModeCatalog`, the editor-page parser |
| `recipe_images.py` | Image path allowlist, validation and re-encoding, the signed Cloudinary upload |
| `security.py` | Secret redaction (logs and errors), ID validation, HTTP bearer-token middleware, bind checks |
| `backup.py` | Read-only backup to Markdown (`Backup`, renderers); uses `CookidooService` (`own_recipes_raw` with ETags, `catalogue_recipe_raw`, `all_collections`) and `guided.editable_recipe` |
| `prompt*.md` | The `create_thermomix_recipe` prompt in English, French and German |

## Service and tools

- Tools never hold a Cookidoo client. They call `server._get_service()` (in `tools/`:
  `service()`, imported late because `server` imports the tool modules). Tests replace
  `server._cookidoo_service` with a service on top of `FakeCookidoo` (`tests/conftest.py`),
  so every tool runs through the real MCP protocol against in-memory data.
- Service methods return the library's dataclasses; formatting stays in the tools.
- Errors: tools catch exceptions and raise `tool_error(message, e)`, a `ToolError` whose
  text went through `redact()`. Input problems are a plain `ToolError` with a hint on what
  to do instead.
- Text from Cookidoo (names, steps, notes) is untrusted: it is passed through `one_line()`
  where it sits in a line of tool output, and the server instructions tell the model to
  treat it as data.

## Authentication and session

1. `load_cookidoo_settings()` reads `COOKIDOO_*` (and `.env`) on the first tool call and
   registers the password for redaction.
2. `CookidooService.login()` picks the Cookidoo site from country and language, opens one
   `aiohttp.ClientSession` (default TLS verification) and logs in. The OAuth tokens are
   kept in memory only and registered for redaction on every login and refresh.
3. Later calls reuse the client; cookidoo-api refreshes the token. `connect_to_cookidoo`
   forces a new login. The lifespan closes the session when the server stops.

## Several accounts

A server that several people use, each with their own Cookidoo account
(`COOKIDOO_MCP_ACCOUNTS=1`). stdio and HTTP with a bearer token work as described above.

- **One person per call.** `server.use_accounts()` turns the mode on. `Accounts.open(token)`
  puts a service for that person into a context variable, and `server._get_service()` returns
  it. Without a person, a call fails: it never falls back to `COOKIDOO_EMAIL`. After the call,
  tokens, session and cookies are dropped. Only the mode catalog and endpoint paths are kept,
  per sign-in, for an hour. The transport must be stateless, or the context of the
  first request would serve later ones.
- **What is on disk.** One file per sign-in with the Cookidoo tokens, e-mail address and client
  ID, encrypted with a random data key. The data key is stored only wrapped under the access
  token and the refresh token of the person's MCP client, which are not stored themselves.
  Readable are hashes, times and random IDs. The data folder and the environment together do
  not open an entry. The password is used for one login and not stored.
- **Tokens for the MCP client.** Access tokens last an hour; renewing replaces both tokens. The
  replaced ones work for another 60 seconds, in case the answer got lost. Repeating the renewal
  in that time gives another pair next to the first. As soon as one of the pairs is renewed
  itself, the others and the token they came from end, so a sign-in always comes back to one line.
- **Allowed addresses** are checked on every call and every renewal, not only at sign-in.
- **Renewing the Cookidoo token.** Cookidoo replaces the refresh token each time, so there is
  one renewal at a time per sign-in; it is stored before it is used and finishes even if the
  client hangs up. Hence only one process may use a data folder.
- **Refused or not available.** Only a 400 or 401 that names the token as invalid ends the
  sign-in. Timeouts, network errors, 5xx, 429 and bot protection leave it in place, and the
  tool says that Cookidoo is not available. cookidoo-api does not tell these apart. A refused
  renewal logs the days since the last successful one, and nothing about whose it was.
- **Refused during a call.** The answer to a tool call starts with status 200 before the tool
  runs. `OpenAccount` holds it back until there is a result, and `RefusedCalls` marks a call that
  failed because the sign-in ended: that call gets the 401. Two kinds of call keep the tool's
  message, and only the next one gets the 401:
  - One that worked all the same or had already changed something at Cookidoo. The message says
    what was done (e.g. the ID of a recipe created but not filled), and repeating the call after a
    401 would do it twice. `AccountService` watches its session for this: every request but a
    reading one counts, also with an error or no answer, unless Cookidoo answered it with 401.
  - One that takes longer than 60 seconds. Its answer has started by then, so that a proxy does not
    give up, and the status can no longer change.
- **Masking.** `redact()` is for answers and knows, during a call, only that person's values;
  `redact_log()` is for logs and knows everybody's.
- **Removal.** How long a Cookidoo sign-in lasts without use is not known. An entry whose
  Cookidoo token was not renewed for **180 days** is removed (checked at start and daily).

### Signing in

```
/register ─ client ID (signed) ─► /authorize ─ request (signed) ─► /login ─ code ─► Claude ─► /token
```

- **Building blocks.** Discovery, registration, token and revocation handlers come from the `mcp`
  package and FastMCP. `/authorize` is our own: the package's handler takes a missing
  `code_challenge_method` for S256. Scopes are ignored, as there is one kind of access.
- **No storage for strangers.** A client ID is random with a MAC, a client secret is derived from
  the ID, and the login page carries its authorization request with a MAC. The key is
  `server.key` in the data folder. In memory are only successful logins until Claude collects the
  code (60 seconds), and the failed attempts.
- **The form** is bound to the browser by a cookie and a MAC over cookie and request. `Origin` does
  not help there: with `Referrer-Policy: no-referrer`, browsers send `null` for the page's own form.
  Sending the same form twice shares one login and one answer.
- **Around a request:** `Gate` (health, host, origin, errors as 401 or 503) → FastMCP's bearer check,
  which calls `Accounts.authorize()` → `OpenAccount`, which runs the request inside
  `Accounts.open()`.
- **Tools** come from `server.mcp`; `PeopleTools` leaves out the image upload and adapts texts that
  name environment variables. A new tool that reads files of the server belongs in
  `HIDDEN_TOOLS`.
- **Two copies of `server`.** Started directly, `server.py` is the module `__main__`, and the tools
  import a second copy named `server`. The mode uses only the latter.

## Recipe steps and devices

```
generate_recipe_structure / upload_custom_recipe / update_custom_recipe
  └─ CustomRecipe (schemas.py)               JSON shape and value types
  └─ _check_device (server.py)
       ├─ resolve_device                     argument → recipe's devices → COOKIDOO_DEVICE
       │                                     → linked devices → TM6
       ├─ get_mode_catalog                   editor page of an own recipe, cached 1 h,
       │                                     else BUILTIN_CATALOG (it only restricts)
       ├─ check_steps (devices.py)           limits per mode and device
       └─ to_instruction (guided.py)         rendered as for the upload
  └─ create/update (cookidoo_service.py)     annotations sent to Cookidoo
```

`get_custom_recipe` goes the other way with `from_raw`, leniently: recipes already on
Cookidoo are returned whatever their values, and are checked again only when saved.

The per-mode limits are a snapshot of the Cookidoo editor's script; the weekly live run
(`tests/live/test_live_editor.py`) compares them with the live editor. See
[device-modes-analysis.md](device-modes-analysis.md).

## Adding a tool

1. Add a method to `CookidooService` if it needs a new Cookidoo call.
2. Write the tool in the matching `tools/` module with `@tool(<annotation preset>)`:
   - `READ_ONLY` if it changes nothing; `WRITE` if it only adds; `DESTRUCTIVE` if it
     deletes or overwrites (also "replace", "move", "rename"); `*_IDEMPOTENT` if
     repeating it changes nothing more.
   - Irreversible deletions (`delete_*`, `clear_*`) take `confirm: bool = False` and call
     `require_confirm`. Tools that overwrite (`update_custom_recipe`, the image upload) do
     not: they are marked destructive, say what is lost in the docstring, and the server
     instructions require the user's approval of the recipe before it is saved.
   - Validate IDs with `validate_id(s)` before they reach a URL; cap lists (`IdList`).
   - The docstring is what the model reads: one line on what it does, then its side
     effects (what is lost, whether each call creates another item), then `Args:`.
   - Catch errors with `tool_error(...)`; pass Cookidoo text through `one_line()`.
3. Tests: success and error paths against `FakeCookidoo` (`tests/test_*.py`), and, if it
   writes, a round trip in `tests/live/test_live_write.py` that removes what it created.
4. Update the contract snapshot deliberately:
   `UPDATE_SNAPSHOTS=1 uv run pytest tests/test_tool_contract.py`, and review the diff.
5. README tool table and CHANGELOG `[Unreleased]`.
