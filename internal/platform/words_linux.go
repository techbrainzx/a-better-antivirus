package platform

// PC is what ABA calls the computer it runs on, in the middle of a sentence:
// on Linux, often a server.
const PC = "machine"

// CleanupStep is the last thing to do after a critical detection.
const CleanupStep = "Strongly consider reinstalling the system: stealers often drop more malware. At the least, look for anything you don't recognise in your crontab (crontab -l), ~/.config/autostart and your systemd user units (systemctl --user list-unit-files)."

// FileManager is what people browse their folders with (the ".hidden" list
// a hidden bait goes on is GNOME Files', Dolphin's, Nemo's and Caja's).
const FileManager = "your file manager"

// TempFolder is where `aba test` (and the other safe tests) put their
// harmless fake program.
const TempFolder = "a temporary folder"
