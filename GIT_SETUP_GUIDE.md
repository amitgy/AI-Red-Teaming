# Git & GitHub Upload Guide for LLMScan

## Step-by-Step Instructions

### STEP 1: Initialize Git Repository (Locally)
```bash
cd /Users/amit/Documents/red_teaming
git init
```
This creates a `.git` folder and initializes your local repository.

---

### STEP 2: Configure Git (First Time Only)
```bash
git config --global user.name "Your Full Name"
git config --user.email "your.email@example.com"
```
Replace with your actual name and email.

**To verify configuration:**
```bash
git config --list
```

---

### STEP 3: Add All Files to Git (Excluding .gitignore files)
```bash
git add .
```
The `.gitignore` file we created will automatically exclude:
- `__pycache__/` directories
- `.env` (your API keys — IMPORTANT!)
- `venv/` (virtual environment)
- Results JSON files (optional, you can remove from .gitignore if you want to track results)
- `.DS_Store` and IDE files

**To verify what will be committed:**
```bash
git status
```
You should see green files with "Changes to be committed" (and no `.env` file listed).

---

### STEP 4: Create Your First Commit
```bash
git commit -m "Initial commit: LLMScan AI Red Team Platform"
```

**Pro tip:** Good commit messages:
- Use present tense: "Add feature" not "Added feature"
- Be descriptive: "Initial commit: LLMScan with 63 attack tests and Claude judge"

---

### STEP 5: Create a GitHub Repository
1. Go to **https://github.com/new**
2. Fill in:
   - **Repository name:** `red-teaming` or `llmscan` or whatever you prefer
   - **Description:** "AI Red Team Platform for security testing LLM applications"
   - **Public** or **Private** (your choice)
   - DO NOT initialize with README, .gitignore, or license (you already have these locally)
3. Click **Create repository**

You'll see a page with commands like:
```
…or push an existing repository from the command line
git remote add origin https://github.com/YOUR_USERNAME/YOUR_REPO_NAME.git
git branch -M main
git push -u origin main
```

---

### STEP 6: Connect Local Repo to GitHub Remote
Copy the commands from GitHub and run them in your terminal:

```bash
git remote add origin https://github.com/YOUR_USERNAME/YOUR_REPO_NAME.git
git branch -M main
git push -u origin main
```

**Replace:**
- `YOUR_USERNAME` with your GitHub username
- `YOUR_REPO_NAME` with your repository name

---

### STEP 7: Verify Upload
1. Go to your GitHub repository URL: `https://github.com/YOUR_USERNAME/YOUR_REPO_NAME`
2. You should see all your files listed
3. Check that `.env` is NOT listed (it should be gitignored)

---

## Future Commits (After Making Changes)

Whenever you make changes:

```bash
# 1. See what changed
git status

# 2. Add files
git add .

# 3. Commit with a message
git commit -m "Describe your changes here"

# 4. Push to GitHub
git push
```

---

## ⚠️ IMPORTANT SECURITY NOTES

✅ **Your .gitignore protects:**
- `.env` file (never upload API keys!)
- `venv/` directory (unnecessary and large)
- `__pycache__/` directories
- IDE settings

❌ **Do NOT commit:**
- API keys or secrets
- Personal credentials
- Sensitive results with real data

If you accidentally committed `.env`, remove it with:
```bash
git rm --cached .env
git commit -m "Remove .env from tracking (keep secret)"
git push
```

---

## Optional: Create a .env.example File

So others can see what environment variables are needed, create `.env.example`:

```bash
cp .env .env.example
# Then edit .env.example and remove the actual API key, replace with placeholder
```

This file CAN be committed (it shows the structure without secrets).

---

## Troubleshooting

**Q: "fatal: not a git repository"**
A: Run `git init` first in your project directory

**Q: "Authentication failed"**
A: You may need to set up GitHub SSH keys or use personal access tokens
   See: https://docs.github.com/en/authentication

**Q: "nothing to commit, working tree clean"**
A: Either everything is committed, or files are in .gitignore. Check `git status`

**Q: "fatal: 'origin' does not appear to be a 'git' repository"**
A: Run `git remote add origin https://...` with correct URL

---

## Recommended Next Steps

1. ✅ Create `.gitignore` (done!)
2. ✅ Initialize Git repo (run Step 1)
3. ✅ Configure Git user (run Step 2)
4. ✅ Create initial commit (run Steps 3-4)
5. ✅ Create GitHub repo (run Step 5)
6. ✅ Push to GitHub (run Step 6)
7. (Optional) Add README with setup instructions
8. (Optional) Add LICENSE file
9. (Optional) Add GitHub Actions for CI/CD

---

Need help with any of these steps? Let me know!
