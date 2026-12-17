# File permissions in Linux

## Project description

In this scenario, I act as a security professional supporting an organization's research team to ensure that file and directory permissions align with the principle of least privilege. Using Linux Bash commands, I inspect existing permissions within the `/home/researcher2/projects` directory, identify unauthorized access rights across regular files, hidden files, and subdirectories, and modify permissions with `chmod` to protect sensitive research data against unauthorized reading, writing, or directory traversal.

## Check file and directory details

To inspect all files, subdirectories, and hidden files along with their detailed permission strings, ownership, and timestamps inside the `/home/researcher2/projects` directory, I navigated to the target directory and listed all entries in long format:

**Commands used:**

```bash
cd /home/researcher2/projects
ls -la
```

**Output:**

```text
total 24
drwxr-xr-x 3 researcher2 research_team 4096 Oct 14 18:40 .
drwxr-xr-x 4 researcher2 research_team 4096 Oct 14 18:40 ..
drwx--x--- 2 researcher2 research_team 4096 Oct 14 18:40 drafts
-rw-rw-rw- 1 researcher2 research_team   46 Oct 14 18:40 project_k.txt
-rw-r----- 1 researcher2 research_team   46 Oct 14 18:40 project_m.txt
-rw-rw-r-- 1 researcher2 research_team   46 Oct 14 18:40 project_r.txt
-rw-rw-r-- 1 researcher2 research_team   46 Oct 14 18:40 project_t.txt
-rw-rw---- 1 researcher2 research_team   46 Oct 14 18:40 .project_x.txt
```

**Explanation:** The `ls -l` option displays extended metadata including the 10-character permission string, user owner (`researcher2`), and group owner (`research_team`). Adding the `-a` flag (`ls -la`) reveals hidden files starting with a period (`.`), uncovering the archived hidden file `.project_x.txt` in addition to the four regular files and the `drafts` subdirectory.

## Describe the permissions string

Taking `project_k.txt` (`-rw-rw-rw-`) as an example, the 10-character string defines the file type and access rights across three owner categories:

- **1st character (`-`):** Indicates the object type. A hyphen (`-`) denotes a regular file, whereas a `d` (as seen on `drwx--x---` for `drafts`) indicates a directory.
- **2nd–4th characters (`rw-`):** Represent permissions for the **user** (file owner, `researcher2`). Here, the owner has read (`r`) and write (`w`) permissions, but no execute (`x`) permission (`-`).
- **5th–7th characters (`rw-`):** Represent permissions for the **group** (`research_team`). The group has read (`r`) and write (`w`) permissions, and no execute (`x`) permission (`-`).
- **8th–10th characters (`rw-`):** Represent permissions for **other** (all remaining system users outside the owner and group). Here, all other users are granted read (`r`) and write (`w`) access, which violates organizational policy.

## Change file permissions

Organizational security policy prohibits granting write access (`w`) to `other` users on any file. Reviewing the `ls -la` output showed that `project_k.txt` had `-rw-rw-rw-`, allowing unauthorized write modifications by `other`. (In addition, `project_m.txt` was restricted so that `research_team` could not read it.)

**Commands used:**

```bash
chmod o-w project_k.txt
chmod g-r project_m.txt
ls -l project_k.txt project_m.txt
```

**Output:**

```text
-rw-rw-r-- 1 researcher2 research_team 46 Oct 14 18:40 project_k.txt
-rw------- 1 researcher2 research_team 46 Oct 14 18:40 project_m.txt
```

**Explanation:** Using `chmod o-w project_k.txt` removed the write permission (`-w`) from `other` (`o`), updating its permission string from `-rw-rw-rw-` to `-rw-rw-r--`. Similarly, `chmod g-r project_m.txt` removed group read access so only `researcher2` retains access (`-rw-------`).

## Change file permissions on a hidden file

The hidden file `.project_x.txt` (prefixed with a period `.`) is an archived research file that must not be writable by anyone, while still allowing both the user (`researcher2`) and the group (`research_team`) to read its contents.

**Commands used:**

```bash
chmod u-w,g-w .project_x.txt
ls -la .project_x.txt
```

**Output:**

```text
-r--r----- 1 researcher2 research_team 46 Oct 14 18:40 .project_x.txt
```

**Explanation:** Running `chmod u-w,g-w .project_x.txt` removed write permissions (`-w`) from both the user (`u`) and the group (`g`) while preserving their read (`r`) permissions. Verifying with `ls -la .project_x.txt` confirms the updated permission string `-r--r-----`, ensuring the archived hidden file is read-only for authorized team members and inaccessible to others.

## Change directory permissions

The subdirectory `drafts` belongs to `researcher2`, and only `researcher2` should be permitted to access the directory and its contents. In the initial listing (`drwx--x---`), the `research_team` group had execute (`x`) permission, allowing group members to enter (`cd` into) the directory.

**Commands used:**

```bash
chmod g-x drafts
ls -ld drafts
```

**Output:**

```text
drwx------ 2 researcher2 research_team 4096 Oct 14 18:40 drafts
```

**Explanation:** Executing `chmod g-x drafts` removed the execute (`x`) permission from the group (`g`), changing the directory's permission string from `drwx--x---` to `drwx------`. As a result, only `researcher2` can read, write, and traverse the `drafts` directory.

## Summary

Through this authorization audit of `/home/researcher2/projects`, I used `ls -la` to inspect file and directory permissions and `chmod` to enforce least-privilege access controls across standard files, hidden files, and subdirectories. Specifically, I revoked world-writable permissions on `project_k.txt`, locked down read-only archive permissions on the hidden file `.project_x.txt`, and restricted directory traversal on `drafts` exclusively to the owner `researcher2`. These actions remediate unauthorized access paths and protect the research team's sensitive data on the Linux system.
