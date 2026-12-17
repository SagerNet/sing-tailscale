package sshpolicy

import "slices"

func (d *Decision) AllowsEnv(name string) bool {
	return slices.ContainsFunc(d.AcceptEnv, func(pattern string) bool {
		return matchAcceptEnvPattern(pattern, name)
	})
}

func matchAcceptEnvPattern(pattern string, target string) bool {
	var (
		patternIndex, targetIndex int
		starPattern               = -1
		starTarget                = -1
	)
	for targetIndex < len(target) {
		switch {
		case patternIndex < len(pattern) && pattern[patternIndex] == '*':
			starPattern = patternIndex
			starTarget = targetIndex
			patternIndex++
		case patternIndex < len(pattern) && (pattern[patternIndex] == '?' || pattern[patternIndex] == target[targetIndex]):
			patternIndex++
			targetIndex++
		case starPattern >= 0:
			patternIndex = starPattern + 1
			starTarget++
			targetIndex = starTarget
		default:
			return false
		}
	}
	for patternIndex < len(pattern) && pattern[patternIndex] == '*' {
		patternIndex++
	}
	return patternIndex == len(pattern)
}
