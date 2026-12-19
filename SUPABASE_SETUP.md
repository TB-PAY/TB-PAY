# TB PAY Supabase setup

The website uses the TB PAY Supabase project and its public publishable key.
Never put a database password, authenticator secret, or `service_role` key in
this repository or in the website.

## Database and merchant provisioning

1. In the Supabase dashboard, open **SQL Editor**.
2. Copy the full `supabase-schema.sql` file from this repository into a new
   query and run it. Re-run the full file to apply later updates; its tables,
   policies, and functions use repeatable migrations.
3. Keep the existing administrator Auth user. Its profile must have
   `role = 'admin'` and `merchant_id = null`.
4. From the repository root, authenticate the Supabase CLI and deploy the
   protected merchant provisioning function:

   ```sh
   npx supabase login
   npx supabase link --project-ref hiwugfsgpradkufakzjt
   npx supabase functions deploy create-merchant
   ```

   The function uses Supabase's server-side `SUPABASE_URL` and
   `SUPABASE_SERVICE_ROLE_KEY` environment values. Never expose the service
   role key in the website or commit it to GitHub.
5. Sign in with the administrator account. On first sign-in, scan the
   Google Authenticator QR and verify the current 6-digit code.
6. In **Super Admin → User Registration**, enter an optional merchant name,
   contact email, and fees, then create the profile. The form generates an
   8-digit merchant ID; the server creates its Auth user, a one-time 10-character
   login password, and a 6-digit payment PIN. The login
   email is `<merchantId>@tbpay.local`; the entered email is saved for contact.
7. Credentials appear once in the admin dialog. Use **Copy All Credentials**,
   **Send via Email**, **WhatsApp**, or **Telegram** to deliver them. The
   selected app receives the credentials; send them only to the intended
   merchant. On the merchant's first login, Supabase Auth generates the
   authenticator QR and setup key for that merchant to scan and verify. The
   TOTP secret is not saved in the merchant record or shared by the admin.
   The first-login marker is cleared after successful MFA. Payment PINs are
   stored as salted hashes and can be changed in merchant settings. Existing
   10-digit payment passwords remain valid until changed to a 6-digit PIN.

This new project starts empty. Merchant accounts and transaction records from
the previous project are not copied automatically.
