"""Descriptor-bound verifier executed inside an ephemeral Harbor Linux container.

Only this fixed, non-secret verifier source is sent in a root command. Prompt
bytes stay in uploaded files; the verifier opens each file relative to one
pinned 0700 directory descriptor and performs hash/ownership/mode operations
through the same file descriptor.

Some minimal Terminal-Bench 2.1 task images (for example git-leak-recovery and
polyglot-c-py) omit python3 while providing Debian Essential perl-base without
Digest::SHA. REMOTE_PRIVATE_PROMPT_VERIFIER_PERL enforces the exact same
descriptor-bound invariants using only core Perl and Fcntl (no path-based root
commands, no external modules).
"""

from __future__ import annotations

import shlex

REMOTE_PRIVATE_PROMPT_VERIFIER = r"""
import hashlib
import os
import re
import stat
import sys


def _snapshot(info):
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
        info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def _open_directory(path):
    if not path.startswith("/") or path == "/":
        raise ValueError("invalid private directory")
    components = path[1:].split("/")
    if any(part in ("", ".", "..") for part in components):
        raise ValueError("invalid private directory")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    if not nofollow or not directory or os.open not in os.supports_dir_fd:
        raise ValueError("descriptor-relative directory access unavailable")
    flags = os.O_RDONLY | directory | nofollow
    fd = os.open("/", flags)
    try:
        for component in components:
            next_fd = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except Exception:
        os.close(fd)
        raise


def _sha256_fd(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    while True:
        chunk = os.read(fd, 8192)
        if not chunk:
            return digest.hexdigest()
        digest.update(chunk)


def _verify_one(directory_fd, filename, expected, limit, owner_uid, owner_gid,
                file_uid, file_gid):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(filename, flags, dir_fd=directory_fd)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_size < 1
                or before.st_size > limit or before.st_nlink != 1):
            raise ValueError("private prompt file type/size/link refused")
        if (before.st_uid, before.st_gid) not in ((0, 0), (owner_uid, owner_gid)):
            raise ValueError("private prompt file owner refused")
        if (before.st_uid, before.st_gid) != (file_uid, file_gid):
            raise ValueError("private prompt process-owner mismatch")
        if _sha256_fd(fd) != expected:
            raise ValueError("private prompt fingerprint mismatch")
        after_read = os.fstat(fd)
        if _snapshot(before) != _snapshot(after_read):
            raise ValueError("private prompt changed during hash")

        # Repair permissions and ownership through the already-open file.
        # No pathname is re-resolved after the descriptor is acquired.
        os.fchown(fd, file_uid, file_gid)
        os.fchmod(fd, 0o600)
        fixed = os.fstat(fd)
        if (not stat.S_ISREG(fixed.st_mode) or fixed.st_uid != file_uid
                or fixed.st_gid != file_gid or stat.S_IMODE(fixed.st_mode) != 0o600
                or fixed.st_nlink != 1 or fixed.st_size != before.st_size):
            raise ValueError("private prompt owner/mode/link repair failed")

        stable_before = _snapshot(fixed)
        if _sha256_fd(fd) != expected:
            raise ValueError("private prompt changed during repair")
        stable_after = os.fstat(fd)
        if stable_before != _snapshot(stable_after):
            raise ValueError("private prompt changed during final hash")
    finally:
        os.close(fd)


def main():
    args = sys.argv[1:]
    if len(args) != 5:
        raise ValueError("invalid private prompt verifier arguments")
    home, eval_digest, compaction_digest, file_uid_text, file_gid_text = args
    if (not re.fullmatch(r"nakata-harbor-private-[0-9a-f]{32}", home.rsplit("/", 1)[-1])
            or not re.fullmatch(r"[0-9a-f]{64}", eval_digest)
            or not re.fullmatch(r"[0-9a-f]{64}", compaction_digest)
            or not re.fullmatch(r"[0-9]{1,10}", file_uid_text)
            or not re.fullmatch(r"[0-9]{1,10}", file_gid_text)):
        raise ValueError("invalid private prompt verifier input")
    file_uid, file_gid = int(file_uid_text), int(file_gid_text)

    directory_fd = _open_directory(home)
    try:
        parent_before = os.fstat(directory_fd)
        if (not stat.S_ISDIR(parent_before.st_mode) or parent_before.st_uid == 0
                or stat.S_IMODE(parent_before.st_mode) != 0o700):
            raise ValueError("private prompt directory owner/mode refused")
        if (file_uid, file_gid) not in ((0, 0),
                                       (parent_before.st_uid, parent_before.st_gid)):
            raise ValueError("private prompt process owner refused")
        _verify_one(directory_fd, "eval.prompt", eval_digest, 8192,
                    parent_before.st_uid, parent_before.st_gid, file_uid, file_gid)
        _verify_one(directory_fd, "compaction.json", compaction_digest, 16384,
                    parent_before.st_uid, parent_before.st_gid, file_uid, file_gid)
        parent_after = os.fstat(directory_fd)
        if _snapshot(parent_before) != _snapshot(parent_after):
            raise ValueError("private prompt directory changed during verification")
    finally:
        os.close(directory_fd)


try:
    main()
except Exception:
    # Do not leak remote paths, prompt bytes, or low-level OS diagnostics.
    print("private Harbor prompt verification failed", file=sys.stderr)
    raise SystemExit(1)
"""

REMOTE_PRIVATE_PROMPT_VERIFIER_PERL = r"""
use strict;
use warnings;

my @K = (
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
);

sub _snapshot {
    my @st = @_;
    return join(":", $st[0], $st[1], $st[2], $st[4], $st[5], $st[3], $st[7], $st[9], $st[10]);
}

sub _sha256_bytes {
    my ($data) = @_;
    my $len = length($data);
    my $bit_hi = int($len / 536870912);
    my $bit_lo = ($len * 8) & 0xffffffff;
    $data .= "\x80";
    my $pad = (56 - (length($data) % 64)) % 64;
    $data .= ("\x00" x $pad) . pack("NN", $bit_hi, $bit_lo);
    my ($h0, $h1, $h2, $h3, $h4, $h5, $h6, $h7) = (
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    );
    my $total = length($data);
    for (my $off = 0; $off < $total; $off += 64) {
        my @w = unpack("N16", substr($data, $off, 64));
        for my $i (16 .. 63) {
            my $w15 = $w[$i - 15];
            my $w2 = $w[$i - 2];
            my $s0 = ((($w15 >> 7) | ($w15 << 25)) ^ (($w15 >> 18) | ($w15 << 14)) ^ ($w15 >> 3)) & 0xffffffff;
            my $s1 = ((($w2 >> 17) | ($w2 << 15)) ^ (($w2 >> 19) | ($w2 << 13)) ^ ($w2 >> 10)) & 0xffffffff;
            $w[$i] = ($w[$i - 16] + $s0 + $w[$i - 7] + $s1) & 0xffffffff;
        }
        my ($a, $b, $c, $d, $e, $f, $g, $h) = ($h0, $h1, $h2, $h3, $h4, $h5, $h6, $h7);
        for my $i (0 .. 63) {
            my $S1 = ((($e >> 6) | ($e << 26)) ^ (($e >> 11) | ($e << 21)) ^ (($e >> 25) | ($e << 7))) & 0xffffffff;
            my $ch = (($e & $f) ^ (((~$e) & 0xffffffff) & $g)) & 0xffffffff;
            my $t1 = ($h + $S1 + $ch + $K[$i] + $w[$i]) & 0xffffffff;
            my $S0 = ((($a >> 2) | ($a << 30)) ^ (($a >> 13) | ($a << 19)) ^ (($a >> 22) | ($a << 10))) & 0xffffffff;
            my $maj = (($a & $b) ^ ($a & $c) ^ ($b & $c)) & 0xffffffff;
            my $t2 = ($S0 + $maj) & 0xffffffff;
            $h = $g;
            $g = $f;
            $f = $e;
            $e = ($d + $t1) & 0xffffffff;
            $d = $c;
            $c = $b;
            $b = $a;
            $a = ($t1 + $t2) & 0xffffffff;
        }
        $h0 = ($h0 + $a) & 0xffffffff;
        $h1 = ($h1 + $b) & 0xffffffff;
        $h2 = ($h2 + $c) & 0xffffffff;
        $h3 = ($h3 + $d) & 0xffffffff;
        $h4 = ($h4 + $e) & 0xffffffff;
        $h5 = ($h5 + $f) & 0xffffffff;
        $h6 = ($h6 + $g) & 0xffffffff;
        $h7 = ($h7 + $h) & 0xffffffff;
    }
    return sprintf("%08x%08x%08x%08x%08x%08x%08x%08x", $h0, $h1, $h2, $h3, $h4, $h5, $h6, $h7);
}

sub _sha256_fd {
    my ($fh, $limit) = @_;
    defined(sysseek($fh, 0, 0)) or die "seek failed\n";
    my $buf = "";
    while (1) {
        my $chunk = "";
        my $n = sysread($fh, $chunk, 8192);
        die "read failed\n" unless defined $n;
        last if $n == 0;
        $buf .= $chunk;
        die "size limit exceeded\n" if length($buf) > $limit;
    }
    return _sha256_bytes($buf);
}

sub _open_directory {
    my ($path) = @_;
    die "invalid private directory\n" unless defined($path) && substr($path, 0, 1) eq "/" && $path ne "/";
    my @raw = split(/\//, substr($path, 1), -1);
    my @parts;
    for my $part (@raw) {
        die "invalid private directory\n" if $part eq "" || $part eq "." || $part eq "..";
        $part =~ /\A([^\/\0]+)\z/ or die "invalid private directory\n";
        push @parts, $1;
    }
    my $flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW;
    sysopen(my $fd, "/", $flags) or die "open root failed\n";
    for my $component (@parts) {
        chdir($fd) or do { close($fd); die "fchdir failed\n"; };
        sysopen(my $next_fd, $component, $flags) or do { close($fd); die "open dir failed\n"; };
        close($fd);
        $fd = $next_fd;
    }
    return $fd;
}

sub _verify_one {
    my ($dir_fh, $filename, $expected, $limit, $owner_uid, $owner_gid, $file_uid, $file_gid) = @_;
    chdir($dir_fh) or die "fchdir failed\n";
    my $flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK;
    sysopen(my $fh, $filename, $flags) or die "open file failed\n";
    my $ok = eval {
        my @before = stat($fh) or die "fstat failed\n";
        die "type/size/link refused\n"
            if !S_ISREG($before[2]) || $before[7] < 1 || $before[7] > $limit || $before[3] != 1;
        die "file owner refused\n"
            unless (($before[4] == 0 && $before[5] == 0)
                    || ($before[4] == $owner_uid && $before[5] == $owner_gid));
        die "process-owner mismatch\n"
            unless ($before[4] == $file_uid && $before[5] == $file_gid);
        die "fingerprint mismatch\n" if _sha256_fd($fh, $limit) ne $expected;
        my @after_read = stat($fh) or die "fstat failed\n";
        die "changed during hash\n" if _snapshot(@before) ne _snapshot(@after_read);

        chown($file_uid, $file_gid, $fh) == 1 or die "fchown failed\n";
        chmod(0600, $fh) == 1 or die "fchmod failed\n";
        my @fixed = stat($fh) or die "fstat failed\n";
        die "repair failed\n"
            if !S_ISREG($fixed[2]) || $fixed[4] != $file_uid || $fixed[5] != $file_gid
               || S_IMODE($fixed[2]) != 0600 || $fixed[3] != 1 || $fixed[7] != $before[7];

        my $stable_before = _snapshot(@fixed);
        die "changed during repair\n" if _sha256_fd($fh, $limit) ne $expected;
        my @stable_after = stat($fh) or die "fstat failed\n";
        die "changed during final hash\n" if $stable_before ne _snapshot(@stable_after);
        1;
    };
    close($fh);
    die "verify failed\n" unless $ok;
}

sub main {
    die "invalid args\n" unless scalar(@ARGV) == 5;
    my ($home, $eval_arg, $comp_arg, $uid_arg, $gid_arg) = @ARGV;
    my $base = $home;
    $base =~ s/\A.*\///;
    die "invalid input\n" unless $base =~ /\Anakata-harbor-private-[0-9a-f]{32}\z/;
    $eval_arg =~ /\A([0-9a-f]{64})\z/ or die "invalid input\n";
    my $eval_digest = $1;
    $comp_arg =~ /\A([0-9a-f]{64})\z/ or die "invalid input\n";
    my $compaction_digest = $1;
    $uid_arg =~ /\A([0-9]{1,10})\z/ or die "invalid input\n";
    my $file_uid = int($1);
    $gid_arg =~ /\A([0-9]{1,10})\z/ or die "invalid input\n";
    my $file_gid = int($1);

    my $dir_fh = _open_directory($home);
    my $ok = eval {
        my @parent_before = stat($dir_fh) or die "fstat dir failed\n";
        die "dir owner/mode refused\n"
            if !S_ISDIR($parent_before[2]) || $parent_before[4] == 0
               || S_IMODE($parent_before[2]) != 0700;
        die "process owner refused\n"
            unless (($file_uid == 0 && $file_gid == 0)
                    || ($file_uid == $parent_before[4] && $file_gid == $parent_before[5]));
        _verify_one($dir_fh, "eval.prompt", $eval_digest, 8192,
                    $parent_before[4], $parent_before[5], $file_uid, $file_gid);
        _verify_one($dir_fh, "compaction.json", $compaction_digest, 16384,
                    $parent_before[4], $parent_before[5], $file_uid, $file_gid);
        my @parent_after = stat($dir_fh) or die "fstat dir failed\n";
        die "dir changed\n" if _snapshot(@parent_before) ne _snapshot(@parent_after);
        1;
    };
    close($dir_fh);
    die "verify failed\n" unless $ok;
}

if (!eval { main(); 1 }) {
    print STDERR "private Harbor prompt verification failed\n";
    exit 1;
}
"""


def build_remote_private_prompt_verify_command(
    qhome: str,
    eval_digest: str,
    compaction_digest: str,
    agent_uid: int,
    agent_gid: int,
) -> str:
    """Build the descriptor-bound remote prompt verification command.

    Prefers isolated python3 (-I -S) when available and falls back to taint-mode
    core Perl (perl -T -MFcntl=:DEFAULT,:mode) on minimal images without python3.
    """
    return (
        "_verify() { "
        "if command -v python3 >/dev/null 2>&1; then "
        f"python3 -I -S -c {shlex.quote(REMOTE_PRIVATE_PROMPT_VERIFIER)} \"$@\"; "
        "elif command -v perl >/dev/null 2>&1; then "
        f"perl -T -MFcntl=:DEFAULT,:mode -e {shlex.quote(REMOTE_PRIVATE_PROMPT_VERIFIER_PERL)} -- \"$@\"; "
        "else printf '%s\\n' 'private Harbor prompt verification failed' >&2; exit 1; fi; "
        "}; _verify "
        f"{qhome} {eval_digest} {compaction_digest} {agent_uid} {agent_gid}"
    )
