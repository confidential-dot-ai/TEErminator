package cmd

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

const skillPath = "../.agents/skills/teerminator/SKILL.md"

func TestTheSkillNamesEveryFlag(t *testing.T) {
	skill, err := os.ReadFile(skillPath)
	if err != nil {
		t.Fatal(err)
	}
	inSkill := doubleDashWord.FindAllString(string(skill), -1)
	inHelp := flagsDefinedIn(t, flagHelpOfEveryCommand())
	if len(inHelp) == 0 {
		t.Fatal("found no flag in the help of any command")
	}

	for _, flag := range inHelp {
		if !slices.Contains(inSkill, flag) {
			t.Errorf("%s does not name %s", skillPath, flag)
		}
	}
}

func flagHelpOfEveryCommand() string {
	root := newRootCmd()
	SetupCommands(root, DefaultName, StartOptions{})
	return flagHelpOf(root)
}

func flagHelpOf(cmd *cobra.Command) string {
	var help strings.Builder
	help.WriteString(cmd.LocalFlags().FlagUsages())
	for _, sub := range cmd.Commands() {
		help.WriteString(flagHelpOf(sub))
	}
	return help.String()
}

var doubleDashWord = regexp.MustCompile(`--[a-z][a-z0-9-]*`)

// flagHelpLine matches a line of flag help and captures the flag it defines, as in "  -o, --output string   file to write".
var flagHelpLine = regexp.MustCompile(`^\s+(?:-\w, )?(--[a-z][a-z0-9-]*)(?:[ [=]|$)`)

func flagsDefinedIn(t *testing.T, flagHelp string) []string {
	t.Helper()
	var flags []string
	for _, line := range strings.Split(strings.TrimRight(flagHelp, "\n"), "\n") {
		defined := flagHelpLine.FindStringSubmatch(line)
		if defined == nil {
			t.Fatalf("cannot tell which flag this line of help defines: %q", line)
		}
		flags = append(flags, defined[1])
	}
	slices.Sort(flags)
	return slices.Compact(flags)
}
