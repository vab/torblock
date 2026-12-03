# Accessibility

This document explains our accessibility commitment, how contributors can help us uphold it, and how to report accessibility issues.

## Priorities

- **Accessibility target:** We work toward [WCAG 2.2 Level AA](https://www.w3.org/TR/WCAG22). This target guides our work but is not a claim of verified conformance.
- **Keyboard support** — every interactive element must be reachable and operable with a keyboard alone, with a visible focus indicator and a logical tab order.
- **Screen reader support** — content uses semantic HTML and a logical heading hierarchy so it can be navigated with VoiceOver, NVDA, JAWS, and similar tools.
- **Readable content** — we use plain language when possible, descriptive link text, sufficient color contrast, semantic lists, and meaningful alternative text.
- **Translations** — languages declare which language they are in code so assistive tech can pronounce them correctly.

## Contributor expectations

- **Testing**
  - Do at least one keyboard-only pass on any changes involving interactive UI elements.
  - Tab order is logical (no jumps, no traps, reaches all interactive controls).
  - Visible focus indicator is always present and has sufficient contrast.
  - All actions work by keyboard (Tab/Shift+Tab, Enter, Space, arrow keys where expected).
  - No keyboard trap (can move into and out of modals, menus, popovers, editors).
- Spot-check screen reader behavior for new components or significant content changes.
  - Able to navigate by headings and landmarks.
  - Controls have clear, accessible labels (programmatic name that matches the action/field purpose).
  - Custom controls expose proper semantics/state (role, name, value; toggles/expanded/selected announced).
  - Lists and list items are announced appropriately.
  - Dynamic updates are announced appropriately (errors, async status, validation, toasts via ARIA live regions as needed).
  - Reading order is logical.
- **Documentation and content**
  - Use a logical heading hierarchy (do not skip levels).
  - Use real list elements (not just formatted to look like a list; same with headings).
  - Use unique, descriptive link text (avoid "click here" / "read more").
  - Provide meaningful alternative text for images; refer to the [W3C alt Decision Tree](https://www.w3.org/WAI/tutorials/images/decision-tree/).
  - For complex images or diagrams, include a text alternative nearby.
  - For tables, provide column and row headers.
  - For videos, provide captions and a transcript.
  - Don't use color as the only way to convey meaning.
  - Content reflows without loss of information or functionality (test at 200% and with narrow widths).
- **CI/CD**
  - PRs may be blocked if they introduce accessibility violations detected by our linting or scanning workflows.
  - Resolve flagged issues, or document why a violation cannot be addressed in the PR description.

## Reporting accessibility issues

<!-- Provide a direct, accessible way to report a barrier or request help. Invite useful context such as the affected task, URL, observed behavior, browser, operating system, and assistive technology. Make screenshots or recordings optional and do not require disability disclosure. -->

If you run into an accessibility barrier, please let us know — we treat accessibility reports as expertise, not complaints.

1. **Open an issue**
2. Include, when possible:
   - What you were trying to do and what went wrong.
   - The page URL.
   - Steps to reproduce
   - Your operating system, browser, and assistive technology (with versions).
   - A screen recording or screenshot, if you're comfortable sharing one.
   - Severity, using the [defined taxonomy](#severity).

### Severity

- **Critical:** Prevents you from completing a core task.
- **Serious:** Significant difficulty, but a workaround exists.
- **Moderate:** Annoyance or inconsistent experience.
- **Minor:** Minor issue with minimal impact on usability.

### How we respond

- We will acknowledge the reporter's experience promptly, respectfully, and constructively  treating accessibility reports as valuable project expertise rather than complaints.
- We will not require reporters to disclose a diagnosis or other personal information.
- We will explain next steps, known limitations, and relevant dependencies.
- Where possible, we will provide a workaround while a fix is in progress.
- We will provide updates when the status or expected timeline changes.
- We may ask the reporter to confirm that a fix resolves the barrier before closing the issue.
- We will thank the reporter for helping improve the project.

### Resolution expectations

After triage, we assign each issue a severity, owner. The project is a fully volunteer uncompensated effort. Issues will be resolved as soon as possible.

- **Critical:** Resolve with best effort.
- **Serious:** Resolve with best effort.
- **Moderate:** Resolve with best effort.
- **Minor:** Resolve with best effort.

## Supported Environments

This project currently only works as a python module for other projects or on the command line.

## Known Limitations

This project is a python module designed for use in other programs or on the command line. It was not designed to produce or generate human readable output.

## Feedback

Accessibility is an ongoing practice, not a one-time fix. If you have suggestions for improving this statement or our practices, please open an issue or a pull request.
