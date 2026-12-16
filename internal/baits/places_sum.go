package baits

// PlacesSHA256 is the SHA-256 of bait-places.txt as this version ships it
// (TestPlacesSHA256 keeps the two in step: change the file, then this). ABA
// uses, installs and fetches only a file that matches it (CheckPlaces). A
// hash isn't the places, so it doesn't make the program look like a
// stealer (see places.go).
const PlacesSHA256 = "03f3bb83fe642a9ae5f701be384848d1fbd52a9b571071de56c16f960e7aa888"
