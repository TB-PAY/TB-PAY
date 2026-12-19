# TB PAY Supabase setup

The website is configured to use the TB PAY Supabase project with its public
publishable key. Never put a database password or `service_role` key in this
repository or in the website.

## Set up the database

1. Open the Supabase project dashboard and go to **SQL Editor**.
2. Open `supabase-schema.sql` from this repository, copy its full contents into
   a new SQL query, and run it.
3. In **Authentication → Users**, create the first administrator user with the
   administrator's email and a new password. Do not reuse a merchant password.
4. Copy that user's UUID. In SQL Editor, run the following after replacing the
   placeholder with the UUID:

   ```sql
   insert into public.tbpay_profiles (user_id, role, merchant_id)
   values ('AUTH_USER_UUID_HERE', 'admin', null);
   ```

5. Sign in to the website with that administrator email and password. From the
   admin portal, create merchant profiles.
6. For each merchant, create a Supabase Auth user with email
   `<merchantId>@tbpay.local`, set a new password, copy the user's UUID, then
   run:

   ```sql
   insert into public.tbpay_profiles (user_id, role, merchant_id)
   values ('AUTH_USER_UUID_HERE', 'merchant', 'MERCHANT_ID_HERE');
   ```

The new project starts empty. Merchant accounts and transaction records from
the previous project are not copied automatically. Merchant passwords must be
created again in Supabase Auth; never store them in the website or GitHub.
