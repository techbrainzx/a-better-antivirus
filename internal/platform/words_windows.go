package platform

// PC is what ABA calls the computer it runs on, in the middle of a sentence.
const PC = "PC"

// CleanupStep is the last thing to do after a critical detection.
const CleanupStep = "Run a Microsoft Defender Offline scan, then strongly consider resetting Windows: stealers often drop more malware."

// FileManager is what people browse their folders with.
const FileManager = "File Explorer"

// TempFolder is where `aba test` (and the other safe tests) put their
// harmless fake program.
const TempFolder = "your Temp folder"
