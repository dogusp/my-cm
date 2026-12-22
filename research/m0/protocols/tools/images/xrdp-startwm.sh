#!/bin/sh
# The session xrdp-sesman starts for the test user: a fixed background colour, so a received
# frame can be checked by its pixels, and an xterm so there is something to draw and type into.
xsetroot -solid '#2e6f9e'
xeyes -geometry 200x150+40+40 &
exec xterm -geometry 80x24+300+200 -bg '#f0f0f0' -fg '#202020'
