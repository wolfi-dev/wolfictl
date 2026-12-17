## wolfictl gh gc issues

Issues garbage collection commands used with GitHub

### Usage

```
wolfictl gh gc issues [flags]
```

### Synopsis

Issues garbage collection commands used with GitHub

Examples:

wolfictl gc issues https://github.com/wolfi-dev/versions --match "version-stream:"


### Options

```
      --all[=true|false]    close all issues if set
  -h, --help[=true|false]   help for issues
      --match string        pattern to match issues against
```

### Options inherited from parent commands

```
      --log-level string   log level (e.g. debug, info, warn, error) (default "WARN")
```

### SEE ALSO

* [wolfictl gh gc](wolfictl_gh_gc.md)	 - Garbage collection commands used with GitHub

