package app

import (
	"errors"
	"strings"
)

func runCompletion(shell string) (Result, error) {
	cmds := "version help commands check language install uninstall autostart module gui config lab ca key identity trust security start stop status connect server client network peer admin route block watchdog logs remote ssh transfer nas protocol proxy monitor debug speedtest signal scan netplane engines token completion"
	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "powershell", "pwsh", "ps":
		script := `Register-ArgumentCompleter -Native -CommandName @('norain','norain.exe','norain-server','norain-server.exe','norains','norains.exe') -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  $cmds = '` + cmds + `'.Split(' ')
  $cmds | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
  }
}`
		return Result{"shell": "powershell", "script": script, "network_io": false}, nil
	case "bash":
		script := `_norain_completions() {
  COMPREPLY=( $(compgen -W "` + cmds + `" -- "${COMP_WORDS[COMP_CWORD]}") )
}
complete -F _norain_completions norain norain-server norains`
		return Result{"shell": "bash", "script": script, "network_io": false}, nil
	case "zsh":
		script := `#compdef norain norain-server norains
_norain() {
  local -a cmds
  cmds=(` + cmds + `)
  _describe 'command' cmds
}
compdef _norain norain norain-server norains`
		return Result{"shell": "zsh", "script": script, "network_io": false}, nil
	default:
		return nil, errors.New("INVALID_ARGUMENT")
	}
}
