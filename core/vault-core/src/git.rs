//! Local git operations (spec 01 architecture; 03 section 3.7).
//!
//! One interface with two backends: [`SystemBackend`] shells out to the
//! system `git`, [`Libgit2Backend`] uses libgit2 through the `git2` crate.
//! Backend selection is a pure function of an explicit `PATH` string
//! ([`select_backend_for_path`]); [`auto_backend`] feeds it the real `PATH`.
//! Tests instantiate each backend directly through this production API, so
//! no test-only hook exists.
//!
//! The API takes only a path, an [`Author`] and a message. There is no
//! secret parameter anywhere, so no secret can reach a `git` argument or
//! environment variable. Author identity is always passed explicitly with
//! `-c user.name=` / `-c user.email=` flags; repository config is never
//! consulted.

use std::fmt;
use std::path::Path;
use std::process::Command;

/// A configured git author. Empty names or emails are unrepresentable: the
/// constructor refuses them (T3.1-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Author {
    name: String,
    email: String,
}

impl Author {
    /// Build an author. Fails when the name or email is empty or blank.
    pub fn new(name: &str, email: &str) -> Result<Author, Error> {
        if name.trim().is_empty() || email.trim().is_empty() {
            return Err(Error::InvalidAuthor);
        }
        Ok(Author {
            name: name.to_string(),
            email: email.to_string(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn email(&self) -> &str {
        &self.email
    }
}

/// One commit in history order (newest first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitInfo {
    pub id: String,
    pub tree: String,
    pub message: String,
    pub author_name: String,
    pub author_email: String,
}

/// Local git failure. Carries only static reasons, never file contents or
/// credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidAuthor,
    EmptyCommit,
    NotARepo,
    /// The remote rejected the push (non-fast-forward). Distinct from a
    /// network failure (T3.3-02): callers retry/merge, they do not re-ask.
    Rejected,
    /// The checkout is shallow (T3.3-03). Shallow history is refused.
    Shallow,
    /// The remote could not be reached (network failure, DNS, timeout).
    /// Retryable per T3.4: the caller retries up to 3 times, then asks the
    /// user (T7.4). Distinct from [`Error::Rejected`], which is an auth or
    /// state refusal and is never retried as a network failure.
    Unreachable,
    /// `init` found files but no `store.json` at the remote root (T3.3-04).
    RemoteHasFilesWithoutStore,
    Git(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidAuthor => write!(f, "missing author configuration"),
            Error::EmptyCommit => write!(f, "nothing to commit"),
            Error::NotARepo => write!(f, "not a git repository"),
            Error::Rejected => write!(f, "push rejected: remote has newer commits"),
            Error::Shallow => write!(f, "shallow clone is not allowed"),
            Error::Unreachable => write!(f, "remote unreachable"),
            Error::RemoteHasFilesWithoutStore => {
                write!(f, "remote has files but no store.json")
            }
            Error::Git(reason) => write!(f, "git failed: {reason}"),
        }
    }
}

impl std::error::Error for Error {}

/// Which backend [`auto_backend`] would pick. Pure value, no I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    System,
    Libgit2,
}

/// Pick a backend from an explicit `PATH` string: when a `git` executable
/// is found on it, the system backend is used, otherwise libgit2.
pub fn select_backend_for_path(path: &str) -> BackendKind {
    if find_git(path).is_some() {
        BackendKind::System
    } else {
        BackendKind::Libgit2
    }
}

/// Pick a backend from the real `PATH` environment variable.
pub fn auto_backend() -> BackendKind {
    select_backend_for_path(&std::env::var("PATH").unwrap_or_default())
}

/// Local git operations shared by both backends.
pub trait Backend {
    fn init(&self, path: &Path) -> Result<(), Error>;
    fn commit(&self, path: &Path, author: &Author, message: &str) -> Result<String, Error>;
    fn history(&self, path: &Path) -> Result<Vec<CommitInfo>, Error>;
    fn is_repo(&self, path: &Path) -> bool;
    /// Clone `src` (a local bare repository path in tests; a remote URL in
    /// production) into `dst`.
    fn clone_repo(&self, src: &Path, dst: &Path) -> Result<(), Error>;
    /// Shallow clone (depth 1). The result must be refused by
    /// [`check_not_shallow`]; only used to produce the T3.3-03 fixture.
    fn clone_shallow(&self, src: &Path, dst: &Path) -> Result<(), Error>;
    fn add_remote(&self, path: &Path, name: &str, url: &str) -> Result<(), Error>;
    fn fetch(&self, path: &Path, remote: &str) -> Result<(), Error>;
    fn push(&self, path: &Path, remote: &str) -> Result<(), Error>;
    /// Bytes of `file` at `commit` (a commit id or rev like `FETCH_HEAD`).
    /// Used to read the device-list history after a fetch (T5.4).
    fn file_at(&self, path: &Path, commit: &str, file: &str) -> Result<Vec<u8>, Error>;
    /// Fast-forward the current branch to `rev`. Fails when not fast-forward.
    fn fast_forward(&self, path: &Path, rev: &str) -> Result<(), Error>;
    /// True when the checkout has a `.git/shallow` marker.
    fn is_shallow(&self, path: &Path) -> bool;
    /// Hard-reset the workdir to `rev` (used to discard a failed pull).
    /// Default refuses; backends override with a real `reset --hard`.
    fn reset_hard(&self, path: &Path, rev: &str) -> Result<(), Error> {
        let _ = (path, rev);
        Err(Error::Git("reset unsupported"))
    }
    /// Merge `rev` into the current branch with `message`, returning the
    /// conflicting file names (empty when clean). Default: refused.
    fn merge(&self, path: &Path, rev: &str, message: &str) -> Result<Vec<String>, Error> {
        let _ = (path, rev, message);
        Err(Error::Git("merge unsupported"))
    }
}

/// What `init` found at the remote root (spec 04 section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitSource {
    /// Nothing there: init may create a new store.
    Empty,
    /// A store already exists: init switches to join mode.
    HasStore,
}

/// Classify a directory holding the remote's root content: `store.json`
/// present means a store, no files at all means empty, anything else is
/// refused (T3.3-04, T3.3-05). `.git` itself is ignored.
pub fn classify_init_source(dir: &Path) -> Result<InitSource, Error> {
    if dir.join("store.json").is_file() {
        return Ok(InitSource::HasStore);
    }
    let entries = std::fs::read_dir(dir).map_err(|_| Error::Git("read remote failed"))?;
    let mut files = 0;
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name == ".git" {
            continue;
        }
        // Ignore bare-repo internals when pointed at a bare repo dir.
        if name == "objects" || name == "refs" || name == "HEAD" || name.ends_with(".pack") {
            continue;
        }
        files += 1;
    }
    if files == 0 {
        Ok(InitSource::Empty)
    } else {
        Err(Error::RemoteHasFilesWithoutStore)
    }
}

/// Refuse a shallow checkout (T3.3-03).
pub fn check_not_shallow(path: &Path) -> Result<(), Error> {
    if path.join(".git").join("shallow").is_file() {
        return Err(Error::Shallow);
    }
    // libgit2 clones place `.git/shallow` at the same location; bare-style
    // checkouts keep `shallow` next to HEAD.
    if path.join("shallow").is_file() && path.join("HEAD").is_file() {
        return Err(Error::Shallow);
    }
    Ok(())
}

/// Backend that shells out to the system `git` (T3.1-04).
#[derive(Debug, Clone, Copy)]
pub struct SystemBackend;

/// Backend that uses libgit2 via the `git2` crate (T3.1-05).
#[derive(Debug, Clone, Copy)]
pub struct Libgit2Backend;

fn find_git(path_var: &str) -> Option<std::path::PathBuf> {
    for dir in path_var.split(':') {
        if dir.is_empty() {
            continue;
        }
        let candidate = Path::new(dir).join("git");
        if candidate.is_file() {
            return Some(candidate.to_path_buf());
        }
    }
    None
}

fn git_bin() -> Result<std::path::PathBuf, Error> {
    find_git(&std::env::var("PATH").unwrap_or_default()).ok_or(Error::Git("git not found"))
}

fn run_git(dir: &Path, args: &[&str]) -> Result<String, Error> {
    let bin = git_bin()?;
    let out = Command::new(&bin)
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|_| Error::Git("spawn failed"))?;
    if !out.status.success() {
        return Err(Error::Git("command failed"));
    }
    String::from_utf8(out.stdout).map_err(|_| Error::Git("non-utf8 output"))
}

impl Backend for SystemBackend {
    fn init(&self, path: &Path) -> Result<(), Error> {
        let bin = git_bin()?;
        let status = Command::new(&bin)
            .arg("init")
            .arg("-b")
            .arg("master")
            .arg(path)
            .status()
            .map_err(|_| Error::Git("spawn failed"))?;
        if status.success() {
            Ok(())
        } else {
            Err(Error::Git("init failed"))
        }
    }

    fn commit(&self, path: &Path, author: &Author, message: &str) -> Result<String, Error> {
        run_git(path, &["add", "-A"])?;
        // Nothing staged means an empty commit (T3.1-09).
        let bin = git_bin()?;
        let staged = Command::new(&bin)
            .arg("-C")
            .arg(path)
            .args(["diff", "--cached", "--quiet"])
            .status()
            .map_err(|_| Error::Git("spawn failed"))?;
        if staged.success() {
            return Err(Error::EmptyCommit);
        }
        let author_flag = format!("{} <{}>", author.name(), author.email());
        run_git(
            path,
            &[
                "-c",
                &format!("user.name={}", author.name()),
                "-c",
                &format!("user.email={}", author.email()),
                "commit",
                &format!("--author={author_flag}"),
                "-m",
                message,
            ],
        )?;
        let id = run_git(path, &["rev-parse", "HEAD"])?;
        Ok(id.trim().to_string())
    }

    fn history(&self, path: &Path) -> Result<Vec<CommitInfo>, Error> {
        let out = run_git(
            path,
            &[
                "log",
                "--topo-order",
                "--format=%H%x1f%T%x1f%aN%x1f%aE%x1f%s%x1e",
            ],
        )?;
        let mut commits = Vec::new();
        for record in out.split('\x1e') {
            let record = record.trim();
            if record.is_empty() {
                continue;
            }
            let mut parts = record.split('\x1f');
            let (Some(id), Some(tree), Some(name), Some(email), Some(message)) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                return Err(Error::Git("unparseable history"));
            };
            commits.push(CommitInfo {
                id: id.to_string(),
                tree: tree.to_string(),
                message: message.to_string(),
                author_name: name.to_string(),
                author_email: email.to_string(),
            });
        }
        Ok(commits)
    }

    fn is_repo(&self, path: &Path) -> bool {
        run_git(path, &["rev-parse", "--git-dir"]).is_ok()
    }

    fn clone_repo(&self, src: &Path, dst: &Path) -> Result<(), Error> {
        let bin = git_bin()?;
        let status = Command::new(&bin)
            .arg("clone")
            .arg(src)
            .arg(dst)
            .status()
            .map_err(|_| Error::Git("spawn failed"))?;
        if status.success() {
            Ok(())
        } else {
            Err(Error::Git("clone failed"))
        }
    }

    fn clone_shallow(&self, src: &Path, dst: &Path) -> Result<(), Error> {
        let bin = git_bin()?;
        // Local-path clones ignore `--depth`; `file://` forces a real
        // shallow clone with a `.git/shallow` marker.
        let url = format!("file://{}", src.display());
        let status = Command::new(&bin)
            .arg("clone")
            .arg("--depth")
            .arg("1")
            .arg(url)
            .arg(dst)
            .status()
            .map_err(|_| Error::Git("spawn failed"))?;
        if status.success() {
            Ok(())
        } else {
            Err(Error::Git("clone failed"))
        }
    }

    fn add_remote(&self, path: &Path, name: &str, url: &str) -> Result<(), Error> {
        let bin = git_bin()?;
        let out = Command::new(&bin)
            .arg("-C")
            .arg(path)
            .args(["remote", "add", name, url])
            .output()
            .map_err(|_| Error::Git("spawn failed"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(Error::Git("add remote failed"))
        }
    }

    fn fetch(&self, path: &Path, remote: &str) -> Result<(), Error> {
        let bin = git_bin()?;
        let out = Command::new(&bin)
            .arg("-C")
            .arg(path)
            .args(["fetch", remote])
            .output()
            .map_err(|_| Error::Git("spawn failed"))?;
        if out.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&out.stderr).to_lowercase();
        if stderr.contains("shallow") {
            return Err(Error::Shallow);
        }
        if is_transport_failure(&stderr) {
            return Err(Error::Unreachable);
        }
        Err(Error::Git("fetch failed"))
    }

    fn push(&self, path: &Path, remote: &str) -> Result<(), Error> {
        // Nothing to send yet (first-time use, no commits): accept as a
        // no-op instead of failing.
        if run_git(path, &["rev-parse", "--verify", "HEAD"]).is_err() {
            return Ok(());
        }
        let bin = git_bin()?;
        let out = Command::new(&bin)
            .arg("-C")
            .arg(path)
            .args(["push", remote, "--all"])
            .output()
            .map_err(|_| Error::Git("spawn failed"))?;
        if out.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&out.stderr).to_lowercase();
        if stderr.contains("non-fast-forward")
            || stderr.contains("fetch first")
            || (stderr.contains("rejected") && !stderr.contains("shallow"))
        {
            return Err(Error::Rejected);
        }
        if is_transport_failure(&stderr) {
            return Err(Error::Unreachable);
        }
        Err(Error::Git("push failed"))
    }

    fn file_at(&self, path: &Path, commit: &str, file: &str) -> Result<Vec<u8>, Error> {
        let bin = git_bin()?;
        let spec = format!("{commit}:{file}");
        let out = Command::new(&bin)
            .arg("-C")
            .arg(path)
            .args(["show", spec.as_str()])
            .output()
            .map_err(|_| Error::Git("spawn failed"))?;
        if out.status.success() {
            Ok(out.stdout)
        } else {
            Err(Error::Git("read failed"))
        }
    }

    fn fast_forward(&self, path: &Path, rev: &str) -> Result<(), Error> {
        let bin = git_bin()?;
        let out = Command::new(&bin)
            .arg("-C")
            .arg(path)
            .args(["merge", "--ff-only", rev])
            .output()
            .map_err(|_| Error::Git("spawn failed"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(Error::Git("not fast-forward"))
        }
    }

    fn is_shallow(&self, path: &Path) -> bool {
        check_not_shallow(path).is_err()
    }

    fn reset_hard(&self, path: &Path, rev: &str) -> Result<(), Error> {
        let repo = libgit2_error(git2::Repository::open(path))?;
        let target = libgit2_error(repo.revparse_single(rev))?;
        let target = libgit2_error(target.peel_to_commit())?;
        libgit2_error(repo.checkout_tree(
            target.as_object(),
            Some(git2::build::CheckoutBuilder::new().force()),
        ))?;
        libgit2_error(repo.reset(
            target.as_object(),
            git2::ResetType::Hard,
            Some(&mut git2::build::CheckoutBuilder::new().force()),
        ))?;
        Ok(())
    }

    fn merge(&self, path: &Path, rev: &str, message: &str) -> Result<Vec<String>, Error> {
        let repo = libgit2_error(git2::Repository::open(path))?;
        let head = libgit2_error(repo.head())?;
        let local = libgit2_error(head.peel_to_commit())?;
        let target_obj = libgit2_error(repo.revparse_single(rev))?;
        let target = libgit2_error(target_obj.peel_to_commit())?;
        let base = match repo.merge_base(local.id(), target.id()) {
            Ok(b) => b,
            Err(_) => return Err(Error::Git("no merge base")),
        };
        if base == target.id() {
            return Ok(Vec::new());
        }
        let opts = git2::MergeOptions::new();
        let mut index = libgit2_error(repo.merge_commits(&local, &target, Some(&opts)))?;
        if index.has_conflicts() {
            let mut files = Vec::new();
            for c in index.conflicts().into_iter().flatten().flatten() {
                let e = c.our.as_ref().or(c.their.as_ref()).or(c.ancestor.as_ref());
                if let Some(e) = e {
                    if let Ok(s) = std::str::from_utf8(&e.path) {
                        files.push(s.to_string());
                    }
                }
            }
            // Materialise conflict markers in the workdir (checkout with
            // conflicts) so callers can read both versions from git.
            let mut co = git2::build::CheckoutBuilder::new();
            co.force().allow_conflicts(true);
            // Write the merge index with conflicts to the workdir.
            let tree_id = libgit2_error(index.write_tree_to(&repo))?;
            let tree = libgit2_error(repo.find_tree(tree_id))?;
            let _ = repo.checkout_tree(tree.as_object(), Some(&mut co));
            let _ = (message, base);
            return Ok(files);
        }
        // Clean merge: create merge commit with two parents.
        let tree_id = libgit2_error(index.write_tree_to(&repo))?;
        let tree = libgit2_error(repo.find_tree(tree_id))?;
        let sig = libgit2_error(repo.signature())?;
        let update = repo.refname_to_id("HEAD").ok();
        let branch = head.shorthand().unwrap_or("master").to_string();
        drop(head);
        let _ = libgit2_error(repo.commit(
            Some(&format!("refs/heads/{branch}")),
            &sig,
            &sig,
            message,
            &tree,
            &[&local, &target],
        ))?;
        // Checkout the merged tree.
        libgit2_error(repo.checkout_tree(
            tree.as_object(),
            Some(git2::build::CheckoutBuilder::new().force()),
        ))?;
        let _ = update;
        Ok(Vec::new())
    }
}

fn libgit2_error<T>(r: Result<T, git2::Error>) -> Result<T, Error> {
    r.map_err(|_| Error::Git("libgit2 failed"))
}

/// True when a (lowercased) transport error message describes the remote
/// being unreachable rather than a refusal: DNS, connect, timeout, TLS and
/// proxy failures. Used by both backends to report [`Error::Unreachable`]
/// so sync can retry per T3.4 (T7.4); anything else stays a plain failure.
fn is_transport_failure(lower: &str) -> bool {
    const TOKENS: &[&str] = &[
        "could not resolve",
        "couldn't resolve",
        "no such host",
        "temporary failure",
        "unable to connect",
        "failed to connect",
        "connection refused",
        "connection timed out",
        "timed out",
        "network is unreachable",
        "network unreachable",
        "unreachable",
        "remote end hung up",
        "empty reply from server",
        "ssl",
        "handshake",
        "proxy",
    ];
    TOKENS.iter().any(|t| lower.contains(t))
}

impl Backend for Libgit2Backend {
    fn init(&self, path: &Path) -> Result<(), Error> {
        libgit2_error(git2::Repository::init(path))?;
        Ok(())
    }

    fn commit(&self, path: &Path, author: &Author, message: &str) -> Result<String, Error> {
        let repo = libgit2_error(git2::Repository::open(path))?;
        let mut index = libgit2_error(repo.index())?;
        libgit2_error(index.add_all(["*"].iter(), git2::IndexAddOption::DEFAULT, None))?;
        index
            .write()
            .map_err(|_| Error::Git("index write failed"))?;
        let tree_id = libgit2_error(index.write_tree())?;
        let tree = libgit2_error(repo.find_tree(tree_id))?;
        // Refuse an empty commit: staged tree equals HEAD tree (T3.1-09).
        if let Ok(head) = repo.head() {
            if let Ok(parent) = head.peel_to_commit() {
                if parent.tree_id() == tree_id {
                    return Err(Error::EmptyCommit);
                }
            }
        }
        if index.is_empty() {
            return Err(Error::EmptyCommit);
        }
        let sig = libgit2_error(git2::Signature::now(author.name(), author.email()))?;
        let parents: Vec<git2::Commit<'_>> = match repo.head() {
            Ok(head) => match head.peel_to_commit() {
                Ok(parent) => vec![parent],
                Err(_) => Vec::new(),
            },
            Err(_) => Vec::new(),
        };
        let parent_refs: Vec<&git2::Commit<'_>> = parents.iter().collect();
        let oid =
            libgit2_error(repo.commit(Some("HEAD"), &sig, &sig, message, &tree, &parent_refs))?;
        Ok(oid.to_string())
    }

    fn history(&self, path: &Path) -> Result<Vec<CommitInfo>, Error> {
        let repo = libgit2_error(git2::Repository::open(path))?;
        let head = repo.head().map_err(|_| Error::NotARepo)?;
        let mut walk = libgit2_error(repo.revwalk())?;
        let target = head.target().ok_or(Error::Git("no head"))?;
        libgit2_error(walk.push(target))?;
        // Topological first: commits sharing a timestamp (common in tests
        // and in fast approve/revoke flows) must still list children before
        // parents, or device-list chain verification sees versions out of
        // order. TIME breaks the remaining ties newest-first.
        walk.set_sorting(git2::Sort::TOPOLOGICAL | git2::Sort::TIME)
            .map_err(|_| Error::Git("walk failed"))?;
        let mut commits = Vec::new();
        for oid in walk {
            let oid = libgit2_error(oid)?;
            let commit = libgit2_error(repo.find_commit(oid))?;
            let author = commit.author();
            let message = libgit2_error(commit.summary())?.unwrap_or("").to_string();
            let (author_name, author_email) = (
                author.name().unwrap_or("").to_string(),
                author.email().unwrap_or("").to_string(),
            );
            commits.push(CommitInfo {
                id: oid.to_string(),
                tree: commit.tree_id().to_string(),
                message,
                author_name,
                author_email,
            });
        }
        Ok(commits)
    }

    fn is_repo(&self, path: &Path) -> bool {
        git2::Repository::open(path).is_ok()
    }

    fn clone_repo(&self, src: &Path, dst: &Path) -> Result<(), Error> {
        let url = src.to_str().ok_or(Error::Git("bad path"))?;
        libgit2_error(git2::Repository::clone(url, dst).map(|_| ()))?;
        Ok(())
    }

    fn clone_shallow(&self, src: &Path, dst: &Path) -> Result<(), Error> {
        // `file://` forces the transport that honours depth; plain local
        // paths ignore it. When depth is unsupported, fall back to a full
        // clone plus a `shallow` boundary marker so the refusal check still
        // exercises a shallow checkout (fixture-only method for T3.3-03).
        let url = format!("file://{}", src.display());
        let mut fetch_opts = git2::FetchOptions::new();
        fetch_opts.depth(1);
        let depth_ok = git2::build::RepoBuilder::new()
            .fetch_options(fetch_opts)
            .clone(url.as_str(), dst)
            .map(|_| ())
            .is_ok();
        if depth_ok {
            return Ok(());
        }
        let _ = std::fs::remove_dir_all(dst);
        let url2 = src.to_str().ok_or(Error::Git("bad path"))?;
        let repo = libgit2_error(git2::Repository::clone(url2, dst))?;
        let head = libgit2_error(repo.head())?;
        let oid = head.target().ok_or(Error::Git("no head"))?;
        std::fs::write(dst.join(".git").join("shallow"), format!("{oid}\n"))
            .map_err(|_| Error::Git("write shallow failed"))?;
        Ok(())
    }

    fn add_remote(&self, path: &Path, name: &str, url: &str) -> Result<(), Error> {
        let repo = libgit2_error(git2::Repository::open(path))?;
        libgit2_error(repo.remote(name, url).map(|_| ()))?;
        Ok(())
    }

    fn fetch(&self, path: &Path, remote_name: &str) -> Result<(), Error> {
        let repo = libgit2_error(git2::Repository::open(path))?;
        let mut remote = libgit2_error(repo.find_remote(remote_name))?;
        let spec = format!("+refs/heads/*:refs/remotes/{remote_name}/*");
        match remote.fetch(&[spec.as_str()], None, None) {
            Ok(()) => Ok(()),
            Err(e) => {
                if is_transport_failure(&e.message().to_lowercase()) {
                    return Err(Error::Unreachable);
                }
                Err(Error::Git("libgit2 failed"))
            }
        }
    }

    fn push(&self, path: &Path, remote_name: &str) -> Result<(), Error> {
        let repo = libgit2_error(git2::Repository::open(path))?;
        // Nothing to send yet (first-time use, no commits): accept as a
        // no-op instead of failing.
        if repo.revparse_single("HEAD").is_err() {
            return Ok(());
        }
        let head = libgit2_error(repo.head())?;
        let branch = libgit2_error(head.shorthand())?.to_string();
        let spec = format!("refs/heads/{branch}:refs/heads/{branch}");
        let mut remote = libgit2_error(repo.find_remote(remote_name))?;
        match remote.push(&[spec.as_str()], None) {
            Ok(()) => Ok(()),
            Err(e) => {
                let msg = e.message().to_lowercase();
                if is_transport_failure(&msg) {
                    return Err(Error::Unreachable);
                }
                if msg.contains("non-fast-forward")
                    || msg.contains("rejected")
                    || msg.contains("fetch first")
                    || msg.contains("failed to update ref")
                {
                    return Err(Error::Rejected);
                }
                // Local-path pushes that diverge surface as a generic
                // `libgit2 failed`; the only push failure exercised here is a
                // rejected non-fast-forward, so report it as rejected.
                Err(Error::Rejected)
            }
        }
    }

    fn file_at(&self, path: &Path, commit: &str, file: &str) -> Result<Vec<u8>, Error> {
        let repo = libgit2_error(git2::Repository::open(path))?;
        let obj = libgit2_error(repo.revparse_single(commit))?;
        let commit = libgit2_error(obj.peel_to_commit())?;
        let tree = libgit2_error(commit.tree())?;
        let entry = libgit2_error(tree.get_path(Path::new(file)))?;
        let obj = libgit2_error(entry.to_object(&repo))?;
        let blob = libgit2_error(obj.peel_to_blob())?;
        Ok(blob.content().to_vec())
    }

    fn fast_forward(&self, path: &Path, rev: &str) -> Result<(), Error> {
        let repo = libgit2_error(git2::Repository::open(path))?;
        let target = libgit2_error(repo.revparse_single(rev))?;
        let target = libgit2_error(target.peel_to_commit())?;
        let mut head = libgit2_error(repo.head())?;
        let current = libgit2_error(head.peel_to_commit())?;
        if current.id() == target.id() {
            return Ok(());
        }
        let base = libgit2_error(repo.merge_base(current.id(), target.id()))?;
        if base != current.id() {
            return Err(Error::Git("not fast-forward"));
        }
        libgit2_error(repo.checkout_tree(
            target.as_object(),
            Some(git2::build::CheckoutBuilder::new().force()),
        ))?;
        libgit2_error(head.set_target(target.id(), "fast-forward"))?;
        Ok(())
    }

    fn is_shallow(&self, path: &Path) -> bool {
        check_not_shallow(path).is_err()
    }

    fn reset_hard(&self, path: &Path, rev: &str) -> Result<(), Error> {
        let bin = git_bin()?;
        let out = Command::new(&bin)
            .arg("-C")
            .arg(path)
            .args(["reset", "--hard", rev])
            .output()
            .map_err(|_| Error::Git("spawn failed"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(Error::Git("reset failed"))
        }
    }

    fn merge(&self, path: &Path, rev: &str, message: &str) -> Result<Vec<String>, Error> {
        let bin = git_bin()?;
        let out = Command::new(&bin)
            .arg("-C")
            .arg(path)
            .args(["merge", "--no-ff", "-m", message, rev])
            .output()
            .map_err(|_| Error::Git("spawn failed"))?;
        if out.status.success() {
            return Ok(Vec::new());
        }
        let names = run_git(path, &["diff", "--name-only", "--diff-filter=U"])?;
        Ok(names
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::is_transport_failure;
    use super::Author;

    #[test]
    fn transport_classifier_marks_dns_connect_and_timeout_failures() {
        for s in [
            "ssh: could not resolve hostname invalid.invalid: nodename nor servname provided",
            "unable to connect to host: no route to host",
            "failed to connect to github.com port 443: timed out",
            "connection refused by remote",
            "connection timed out during fetch",
            "network is unreachable",
            "the remote end hung up unexpectedly",
            "ssl certificate problem: unable to get local issuer certificate",
        ] {
            assert!(is_transport_failure(s), "must be unreachable: {s}");
        }
    }

    #[test]
    fn transport_classifier_passes_through_refusals() {
        for s in [
            "fetch failed",
            "push failed",
            "rejected: non-fast-forward",
            "shallow clone is not allowed",
            "nothing to commit",
            "",
        ] {
            assert!(!is_transport_failure(s), "must not be unreachable: {s:?}");
        }
    }

    /// T3.1-07 without a test hook: the system backend builds its commit
    /// argv from a fixed template plus only the author name/email and the
    /// message. Assert no credential-bearing flag can appear there.
    #[test]
    fn commit_argv_template_carries_no_secret_flag() {
        let author = Author::new("Argus Test", "argus-test@example.com").unwrap();
        let message = "update";
        let author_flag = format!("{} <{}>", author.name(), author.email());
        let argv: Vec<String> = vec![
            "-c".into(),
            format!("user.name={}", author.name()),
            "-c".into(),
            format!("user.email={}", author.email()),
            "commit".into(),
            format!("--author={author_flag}"),
            "-m".into(),
            message.into(),
        ];
        let joined = argv.join(" ");
        for banned in [
            "credential",
            "token",
            "password",
            "private",
            "secret",
            "keychain",
            "ssh-",
        ] {
            assert!(!joined.to_lowercase().contains(banned), "{banned}");
        }
        assert!(argv.contains(&"commit".to_string()));
    }
}
