## wolfictl apk ls



### Usage

```
wolfictl apk ls [flags]
```

### Synopsis



### Examples

wolfictl apk ls https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz

### Options

```
      --full[=true|false]     print the full url or path
  -h, --help[=true|false]     help for ls
      --json[=true|false]     print each package as json
      --latest[=true|false]   print only the latest version of each package
      --newer-than duration   print only packages newer than this duration ago
  -P, --package string        print only packages with the given name
```

### Options inherited from parent commands

```
      --log-level string   log level (e.g. debug, info, warn, error) (default "WARN")
```

### SEE ALSO

* [wolfictl apk](wolfictl_apk.md)	 - 

