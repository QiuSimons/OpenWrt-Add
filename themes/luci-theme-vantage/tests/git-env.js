'use strict';

// Git hooks export their own index and worktree. Give every fixture a
// fresh environment, including programs that call Git on its behalf.
module.exports = function gitEnv(repo, temp = repo) {
	return {
		PATH: process.env.PATH, HOME: repo, GIT_CONFIG_NOSYSTEM: '1',
		TMPDIR: temp, TMP: temp, TEMP: temp
	};
};
