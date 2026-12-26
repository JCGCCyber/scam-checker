# Test messages

`messages.json` holds 540 messages written for testing. **They're made up. Don't open the links in the ones marked `scam`.** Company names appear because scammers borrow them, and a match with any real person, number or website is a coincidence.

- `label`: `scam` or `genuine`
- `set`: the batch it was written in. Some batches were written to find problems, others were held back to check the fixes.
- `from`: the sender, when the test needs one

`long-messages.json` holds 28 longer ones, 14 scams and 14 genuine letters such as school newsletters and bank notices. They were written before version 2.6 changed how long emails are read.

Two of the short scams are missed and one genuine bank alert gets "Be careful with this one." The tests allow for those and fail if the numbers get worse.
