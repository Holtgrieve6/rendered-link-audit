# Upload this repository

Suggested repository name: `rendered-link-audit`

Description: `Audit links from rendered documentation HTML with bounded same-origin checks, redirect records, and conservative anchor review.`

1. Create a repository with the suggested name, or open an existing empty repository.
2. Extract the publication ZIP on your computer.
3. Choose **Add file → Upload files**. Upload the contents of the `rendered-link-audit` folder, preserving its subfolders. `README.md` must be at the repository root.
4. Include `.gitignore`. In macOS Finder, press **Command + Shift + .** to reveal hidden files before selecting the contents.
5. Commit the upload. Open the README and check the example report links.

Do not upload the ZIP itself, a populated `.env` file, `.venv`, `__pycache__`, or your generated `runs` folder. The `examples/demo` directory contains the intended committed sample report.

`REPOSITORY.json` stores the suggested name, description and topics for copying into GitHub's repository settings. It is not an application configuration file.

Before running the live collector, replace the example inventory only with source URLs you have verified return directly without redirects. Keep `source_urls_are_final: true` only after that check. Source-page redirects are unsupported because the SDK result does not establish the final document URL; the report labels relative-link resolution as an assumption about the requested source URL.
