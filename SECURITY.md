# Reporting a security issue

Baseline is a project about evidence, so a vulnerability report here is held to the same
standard as anything else: it gets an owner, a date and a written outcome.

## What to report

- A defect in the reference validator or the check scripts — particularly anything that
  could cause a check to report **pass** when it should not. A false pass is the most
  serious class of bug this project can have.
- A way to make a Baseline artifact, Registry entry or OSCAL document assert something
  the evidence does not support.
- A vulnerability in the published site.

## What is not a vulnerability here

- A check that fails to detect a weakness in an assessed system is a coverage gap, not a
  vulnerability in Baseline. Open a normal issue — those are welcome and useful.
- A disagreement with a crosswalk mapping. Also welcome, also a normal issue.

## How

Email `security@thebaselinefoundation.org`, or open a private security advisory through
GitHub's "Report a vulnerability" on this repository. Please include what you did, what
happened, and what you expected.

We will acknowledge within five working days and tell you what we intend to do. If the
issue is a false pass, we will say so publicly in the changelog when it is fixed, naming
which check and which versions were affected — an adopter who relied on that check needs
to know their artifact overstated their position.

## Scope note

The validator executes check scripts with the assessed repository as the working
directory. Scripts shipped here are intended to be safe to run against untrusted code —
they read, they do not write, and Python is invoked in isolated mode so a module planted
in the assessed repository cannot be imported. If you find a way around that, it is
exactly the kind of report this page is for.
