# hash-identifier-offline — what kind of hash is this? Answered locally, never pasted online

**Paste any hash and get its likely type (MD5, SHA-256, bcrypt, Argon2…) with an honest note on ambiguity — 100% offline, no dependencies, EN/AR.**
**الصق أي هاش واعرف نوعه المرجح (MD5 أو SHA-256 أو bcrypt أو Argon2…) مع توضيح صريح لاحتمالات الالتباس — أوفلاين بالكامل ومن غير مكتبات، بالعربي والإنجليزي.**

## Try it | جرّبها

```bash
python3 hash_identifier.py 5d41402abc4b2a76b9719d911017c592
# Likely type(s) | النوع المرجح (32 chars):
#   - MD5: 128-bit; broken for security, still seen for checksums
#   - NTLM: Windows password hash, same length as MD5

python3 hash_identifier.py '$2b$12$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
#   - bcrypt: password hash with cost factor and salt built in

# JSON for scripts, or stdin
echo e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 | python3 hash_identifier.py --json
```

Exit codes: `0` = a likely type was found, `1` = unknown shape — so it drops straight into scripts.

## Details | التفاصيل

Identification is by **shape only** — length, character set, and known prefixes (`$2b$` bcrypt, `$argon2id$`, `$6$` SHA-512-crypt, LDAP `{SSHA}`, …). Several algorithms share one shape (a 64-char hex string can be SHA-256, SHA3-256, or BLAKE2s), so the tool always shows the shortlist instead of pretending to be certain. That honesty is the point: shape narrows it down, context decides.

التعريف بالشكل بس — الطول والحروف والبادئات المعروفة. خوارزميات كتير بتشارك نفس الشكل (٦٤ حرف هيكس ممكن تكون SHA-256 أو SHA3-256 أو BLAKE2s)، فالأداة بتعرض الاحتمالات كلها بدل ما تدّعي يقين مش موجود. الشكل بيضيّق الاحتمالات، والسياق هو اللي بيحسم.

Why offline? Hashes often come from logs, dumps, or CTF/lab work you should not paste into a random website. This tool never leaves your machine: no network, no dependencies, just Python 3.10+ standard library.

## Tests | الاختبارات

```bash
python3 -m pytest tests/ -q
```

## Transparency | الشفافية

Built with AI assistance and published under Mohamed's (Dark Soul) supervision and review — not hand-written by him, and never claimed otherwise.
اتعملت بمساعدة الذكاء الاصطناعي واتنشرت تحت إشراف محمد (Dark Soul) ومراجعته — مش مكتوبة بإيده ومش بندّعي غير كده.

MIT License. ⭐ If it helped you, a star helps other learners find it.
