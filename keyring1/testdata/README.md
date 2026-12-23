`keyring.js` is an unedited copy of ky-ui `src/keyring.js` at commit
`ad0d14795e5819391766f5595c1b7985f754d9f6`
(SHA-256 `b5d30fc0574cf635ea771443d5ab74f570dddfd5a3ae13b3638205bbccf7b986`).
`TestKeyringJS` exchanges envelopes with it. To test another version first:

    KY_KEYRING_JS=/path/to/ky-ui/src/keyring.js go test ./keyring1 -run TestKeyringJS

`interop.mjs` is the Node half of that test. The subkeys in these tests are test keys.
