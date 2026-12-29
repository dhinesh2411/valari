package com.dhinesh2411.valari;

/** Documented Termux RUN_COMMAND integration constants (termux/termux-app). */
final class Termux {
    private Termux() {}

    static final String PACKAGE = "com.termux";
    static final String RUN_COMMAND_SERVICE = "com.termux.app.RunCommandService";
    static final String ACTION_RUN_COMMAND = "com.termux.RUN_COMMAND";

    static final String EXTRA_COMMAND_PATH = "com.termux.RUN_COMMAND_PATH";
    static final String EXTRA_ARGUMENTS = "com.termux.RUN_COMMAND_ARGUMENTS";
    static final String EXTRA_WORKDIR = "com.termux.RUN_COMMAND_WORKDIR";
    static final String EXTRA_BACKGROUND = "com.termux.RUN_COMMAND_BACKGROUND";
    static final String EXTRA_RUNNER = "com.termux.RUN_COMMAND_RUNNER";
    static final String EXTRA_COMMAND_LABEL = "com.termux.RUN_COMMAND_COMMAND_LABEL";
    static final String EXTRA_COMMAND_DESCRIPTION = "com.termux.RUN_COMMAND_COMMAND_DESCRIPTION";
    static final String EXTRA_PENDING_INTENT = "pendingIntent";

    static final String EXTRA_PLUGIN_RESULT_BUNDLE = "result";
    static final String RESULT_STDOUT = "stdout";
    static final String RESULT_STDERR = "stderr";
    static final String RESULT_EXIT_CODE = "exitCode";
    static final String RESULT_ERR = "err";
    static final String RESULT_ERRMSG = "errmsg";

    static final String RUNNER_APP_SHELL = "app-shell";
    static final String PERMISSION_RUN_COMMAND = "com.termux.permission.RUN_COMMAND";

    static final String PREFIX = "/data/data/com.termux/files/usr";
    static final String HOME = "/data/data/com.termux/files/home";
    static final String BASH = PREFIX + "/bin/bash";

    static final String RESULT_ACTION = "com.dhinesh2411.valari.action.TERMUX_RESULT";
    static final String RESULT_EXTRA_TOKEN = "com.dhinesh2411.valari.extra.RESULT_TOKEN";

    static String resultUri(String token) {
        return "valari://termux-result/" + token;
    }
}
