# PackGO demo: check a neglected shop, ask why a package is there, then see what
# PackGO would repair. Regenerate from the repository root (Windows, after
# .\build.ps1):
#   vhs docs/assets/demo.tape
Output docs/assets/demo.gif

Set Shell "powershell"
Set FontSize 15
Set Width 1000
Set Height 1000
Set Padding 20
Set TypingSpeed 35ms
Set Theme { "name": "Larch", "background": "#0B0D0C", "foreground": "#ECEAE6", "cursor": "#DE8B4B" }

Hide
# Colors on even if the recording shell inherits NO_COLOR.
Type 'Remove-Item Env:NO_COLOR -ErrorAction SilentlyContinue; $env:Path = "$PWD;$env:Path"; cd examples; Clear-Host'
Enter
Sleep 1s
Show

Type 'packgo weak-shop --min-severity critical'
Sleep 400ms
Enter
Wait+Screen@60s /harmful/
Sleep 7s

Type 'cls; packgo why qs weak-shop'
Sleep 400ms
Enter
Wait+Screen@30s /npm install express/
Sleep 5s

Type 'cls; packgo fix weak-shop'
Sleep 400ms
Enter
Wait+Screen@30s /with their commands/
Sleep 5s
