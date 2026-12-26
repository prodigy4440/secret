# Completes command lines in PowerShell, as Tab does. Started by completion.py, in its folder.
$ErrorActionPreference = 'Stop'
$env:MADEUP_KEEP = 'x'
secret completions powershell | Out-String | Invoke-Expression

$cases = @(
  @('secret brok', 'secret broker'),
  @('secret get fixture/d', 'secret get fixture/dev'),
  @('secret get ', 'secret get fixture/broker'),
  @('secret run --env KEY=fixture/d', 'secret run --env KEY=fixture/dev'),
  @('secret run --cl', 'secret run --clean-env'),
  @('secret run --clean-env --keep MADEUP_K', 'secret run --clean-env --keep MADEUP_KEEP'),
  @('secret access allow codex fixture/broker --fe', 'secret access allow codex fixture/broker --fetch'),
  @('secret access allow codex fixture/broker --action tabfolder/on',
    'secret access allow codex fixture/broker --action tabfolder/only-file.json'),
  @('secret restore tabfolder/on', 'secret restore tabfolder/only-file.json'),
  @('secret restore tabfolder/only-file.json --ap', 'secret restore tabfolder/only-file.json --apply'),
  @('secret run --env A=fixture/dev -- cat tabfolder/on',
    'secret run --env A=fixture/dev -- cat tabfolder/only-file.json'),
  @('secret run --env A=fixture/dev -- Get-ChildI', 'secret run --env A=fixture/dev -- Get-ChildItem'),
  # Only what is before the cursor counts, and only the command it is in.
  @('Get-Date; secret get fixture/d', 'Get-Date; secret get fixture/dev')
)
# Right after `--` there is no word at all, which must not be an error.
$Error.Clear()
$line = 'secret run --env A=fixture/dev -- '
$null = TabExpansion2 -inputScript $line -cursorColumn $line.Length
if ($Error.Count) { throw "after --: $($Error[0])" }

# Older versions pass an empty word to a program in another way, which this setting brings back.
foreach ($passing in 'Standard', 'Legacy') {
  $global:PSNativeCommandArgumentPassing = $passing
  foreach ($case in $cases) {
    $found = TabExpansion2 -inputScript $case[0] -cursorColumn $case[0].Length
    if ($found.CompletionMatches.Count -eq 0) { throw "${passing}: '$($case[0])' gave nothing" }
    $text = $found.CompletionMatches[0].CompletionText -replace '^\.[/\\]', '' -replace '\\', '/'
    $line = $case[0].Substring(0, $found.ReplacementIndex) + $text
    if ($line -cne $case[1]) { throw "${passing}: '$($case[0])' gave '$line'" }
  }
}
