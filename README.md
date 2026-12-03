# libernt-workbench

Tools and notes for developing [LiberNT](https://github.com/LiberNT/LiberNT) on a Mac (Apple silicon), testing it in QEMU and on real hardware. Nothing here is part of LiberNT itself.

| Folder | What it holds |
|---|---|
| [`lntpush/`](lntpush/) | Update a LiberNT machine over the network from a build host, without reflashing. Also sends logs and crash dumps back and fetches shared files. |
| [`vm/`](vm/) | Scripts that run LiberNT and a Windows 11 reference VM under QEMU with HVF, and the build environment file. |
| [`dump/`](dump/) | Small Python helpers for reading LiberNT crash dumps and comparing PE images. |
| [`notes/`](notes/) | Notes on building on macOS, the Windows 11 reference VM and kernel debugging. |

## License

GPL-3.0, the same license as LiberNT. See [LICENSE](LICENSE).
