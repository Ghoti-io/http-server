# Reporting a vulnerability

Report it privately, through GitHub's private vulnerability reporting on this
repository (the Security tab, "Report a vulnerability"), rather than in a
public issue. The input, the call that misbehaves, the commit you tested and
the platform are what make a report easiest to act on.

## No support and no warranty

This library has not been released, and no version of it is supported. Nothing
here promises a response, a fix, a timeline, an advisory or credit.

The library is distributed under the GNU Lesser General Public License version
3, WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
or FITNESS FOR A PARTICULAR PURPOSE. The disclaimer of warranty and the
limitation of liability are sections 15 and 16 of the GNU General Public
License (`COPYING`), which the Lesser General Public License incorporates.
Nothing in this file, or anywhere else in the documentation, changes them.

## What is worth reporting

The library is a scaffold: it reads no input, opens no socket and starts no
thread yet. Once it does, these are the shapes worth a report:

- A read or write outside a buffer, a use after free, or undefined behavior
  reached from bytes a peer sends, including one that only a sanitizer sees.
- Memory held, or work done, on a peer's behalf beyond the limits the library
  was given, or far out of proportion to what the peer sent.
- A connection, a lookup or an exchange that outlives the deadline it was
  given.
