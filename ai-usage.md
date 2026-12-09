# Use of AI in this project

Checklist item W-13 asks us to document how AI was used. This page states it plainly.

## Summary

Almost all code, infrastructure definitions, pipeline definitions and documentation in this
repository were **written by AI agents**, under the direction and review of the team.
The team set the requirements, made the scope and design choices, approved the plan, and is
responsible for understanding and defending every part of the result.

## Tools and roles

| Tool | Role |
|------|------|
| Claude Code — Claude Fable 5.2 ("director") | Planned the work, split it into tasks, wrote the task briefs, re-ran the checks after each task, wrote the documentation and the decision log. Wrote no application code. |
| Claude Opus (sub-agent) | The harder tasks: Terraform, the security core (login, sessions, CSRF, lockout, headers, logging), two-factor login, GitHub Actions workflows, fixes for review findings. |
| Claude Sonnet (sub-agent) | The simpler tasks: project skeleton, forum posts and comments, small infrastructure fixes. |
| OpenAI Codex | Independent second opinion: one review of the architecture before coding, and two read-only security reviews (application; Terraform and pipelines) after coding. |

## Limits of the AI work

AI-generated code may contain errors or security vulnerabilities. Therefore, the implementation was reviewed and tested by the team and subjected to additional security reviews.

The team is responsible for verifying the functionality and security of the final application.

## To be completed by the team

Which parts each team member reviewed and can explain.

- Jakub Dziwoki, Stanislaw Trojanowski: Reviewed the application and its source code, including its functionality, implementation and security mechanisms.
- Jakub Wysocki: Reviewed the cloud deployment and infrastructure, including the configuration and deployment process.