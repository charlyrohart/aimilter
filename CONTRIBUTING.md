# Contributing

## Report a problem

[Open an issue](https://github.com/charlyrohart/aimilter/issues) with:

- the version, from `aimilter --version`, and your mail server and system
- the output of `sudo aimilter check`
- the line about the message in `/var/log/aimilter/aimilter.log`, or the output of
  `aimilter scan`

Issues are public. Remove names, addresses and anything else that is private, and
never attach mail of other people.

## Change the code

You need Rust 1.91 or later and a C compiler.

    cargo test

This runs the unit tests. The end-to-end tests are not in this repository.

Please describe what you changed and why in the pull request, and add a test if it
changes how mail is judged. Changes to the milter itself should be tried with both
Postfix and Sendmail, because they behave differently.

The code on GitHub gets one commit per release. An accepted change is taken over
into the next one.
