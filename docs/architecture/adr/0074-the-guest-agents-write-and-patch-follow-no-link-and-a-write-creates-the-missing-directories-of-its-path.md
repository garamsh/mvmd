# ADR 0074: The Guest Agent's write and patch follow no link, and a write creates the missing directories of its path

> Status: accepted
> Date: 2026-12-05

Append-only: once merged, the body below is not rewritten. A fact later found wrong is corrected in an appended note, not edited out; a revised decision is a new ADR that supersedes this one.

## Context

Every Guest Agent file call acted on what its path names after following symbolic links ([guest.md](../guest.md), as it stood before this ADR): a write or a patch replaced the resolved regular file, so a link to a file stayed a link and its target changed. Code running in the guest can plant a link where a client is about to write, at the final component or at a directory on the way, and so redirect the write to a file the client never named: a client that writes `/workspace/app/config` writes wherever `/workspace/app` points. A client cannot rule this out by checking first, since the guest can swap the link in between the check and the write; only the agent, which opens the path, can. A write to a path whose directory does not exist was not found, so a client that writes a tree first creates each directory with an exec, which follows links of its own. naru asked for both (naru #455, naru #488).

## Decision

**A write and a patch follow no link at any component of their path.** The agent opens the directory the file is in from the root by one `openat2` with `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS` and `RESOLVE_BENEATH`. Where that does not open it — a component is missing, a link or no directory, or the kernel predates `openat2` — it walks from the root one component at a time, each opened with `O_NOFOLLOW` and `O_DIRECTORY`, and the walk decides the answer. A component other than the last that is a link, or that exists and is no directory, is invalid with a `WrongFileKind` detail naming that component and a directory; nothing is written.

**A link at the final component is replaced by a write, and refused by a patch.** The new content goes to a temporary file created in the opened directory with `O_EXCL` and `O_NOFOLLOW` and is renamed over the name within that directory, so whatever the name held, a link included, is replaced and a link's target is never touched. A patch reads the content it applies to, and a link is no regular file to read without following it, so a patch at a link is invalid with a `WrongFileKind` detail naming a regular file. A directory, device, FIFO or socket at the name stays refused by both.

**A write creates each missing directory of its path; a patch creates none.** A directory is created with `mkdirat`, mode 0700, owned by the agent's effective user and group — root, the user the agent writes files as — and set to 0700 again after the create, so a parent's setgid bit does not carry over. It is then opened with `O_NOFOLLOW`, so a link swapped in after the create refuses the call. Every refusal for a link or a non-directory already on the path comes before the first directory is created, since below a missing directory everything is missing too. A write that fails later, at the digest or by a broken stream, keeps the old content and leaves the directories it created: removing them would race a guest that has since used them. A patch of a path whose directory is missing is not found.

**A read, a listing and a search still follow links, and so does the placement of `RunConfig.files` (ADR 0048).** A read sends bytes out and changes nothing in the guest, so a planted link redirects nothing a client did not already allow by reading.

## Consequences

A client that writes into a guest it does not trust gets the file it named or a refusal, never a file elsewhere. A client that wrote through a link to a file on purpose now replaces the link instead, and one that patched through a link is refused; neither was relied on by naru, the only client. A client writes a file into a directory that does not exist in one call. A failed write can leave empty directories behind. The runtime API's messages do not change, so the version stays `v1alpha2`; the change is in what the agent does with a path.

## Signs the decision was wrong

Clients write through links on purpose and ask for a flag to follow them. A guest image keeps a directory a client writes into behind a link — `/var/run`, a home directory moved to another disk — and writes there are refused in practice. Clients ask for a mode or owner other than 0700 and root for the directories a write creates, or for a write that creates nothing. Empty directories left by failed writes are seen as a problem.
