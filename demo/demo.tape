Output demo/assets/demo.gif
Output demo/assets/demo.mp4

Set Shell "bash"
Set FontSize 15
Set Width 1200
Set Height 780
Set Padding 16
Set Framerate 10
Set TypingSpeed 30ms
Set Theme "Builtin Dark"

Hide
Type "export PATH=/usr/bin:/bin:/usr/local/bin:$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
Enter
Type "export DEMO_PACE=1"
Enter
Show

Type "./demo/run.sh"
Enter
Sleep 90s
