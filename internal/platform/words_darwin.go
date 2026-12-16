package platform

// PC is what ABA calls the computer it runs on, in the middle of a sentence.
const PC = "Mac"

// CleanupStep is the last thing to do after a critical detection.
const CleanupStep = "Strongly consider erasing the Mac and reinstalling macOS (back up your documents, not your apps): stealers often drop more malware. At the least, remove anything you don't recognise from System Settings > General > Login Items & Extensions (just Login Items on older macOS)."

// FileManager is what people browse their folders with.
const FileManager = "Finder"

// TempFolder is where `aba test` (and the other safe tests) put their
// harmless fake program.
const TempFolder = "a temporary folder"
