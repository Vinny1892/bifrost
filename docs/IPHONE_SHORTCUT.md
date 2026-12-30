# Send files from the iPhone (Shortcut)

The iPhone share sheet can send a file straight to Bifrost through a Shortcut.
The file then appears under **My files** on every device signed in to the
same account.

## 1. Create a token

Settings → **iPhone Shortcut** → name it (e.g. "iPhone") → **Create token**.
Copy the token (`bft_…`): it is shown only once. A token can only upload files
as you; revoke it there if the phone is lost.

## 2. Build the Shortcut

In the Shortcuts app → **+**:

1. Shortcut settings (ⓘ) → turn on **Show in Share Sheet**, accept **Files**
   and **Images**.
2. Add the action **Get Contents of URL**:
   - URL: `https://bifrost.vinny.dev.br/api/upload`
   - Method: **POST**
   - Headers: `Authorization` = `Bearer bft_…` (your token)
   - Request Body: **Form**, add a field of type **File** named `file`,
     value **Shortcut Input**.
3. Optional: add **Show Notification** "Sent to Bifrost".
4. Name it "Send to Bifrost".

## 3. Use it

Photos / Files → Share → **Send to Bifrost**. Open Bifrost on the computer:
the file is in **My files** (the list refreshes every 20 s).

Limits are the same as a browser upload (size limit and your quota); files
expire after 7 days.
