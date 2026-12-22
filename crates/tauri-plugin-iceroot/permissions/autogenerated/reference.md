## Default Permission

Every command of the SDK except `allow-keystore-decrypt`, the validator's own (`allow-id-draft-validator-resign`, `-register`, `-update` and `allow-id-draft-share-declare`, which a desktop application grants itself), and the other `wallet_*` commands (`wallet_phrase_*`, `wallet_seal_*`, `wallet_unlock`, `wallet_reveal`, `wallet_export`, `wallet_restore`, which a wallet application grants itself): recovery phrases, the vote library, the keystore, ownership proofs (in a build with the feature `legacy`), locking the webview's wallets (`allow-wallet-lock`), and the ID chain's keys, links, transactions and name authorizations. Reading the recovery phrase out of a keystore, which only a backup screen needs, is `allow-keystore-decrypt`.

#### This default permission set includes the following:

- `allow-version`
- `allow-profile-capabilities`
- `allow-phrase-generate`
- `allow-phrase-check`
- `allow-vote-call`
- `allow-keystore-encrypt`
- `allow-keystore-inspect`
- `allow-keystore-change-password`
- `allow-keystore-reencrypt`
- `allow-keystore-armor`
- `allow-keystore-dearmor`
- `allow-keystore-check-params`
- `allow-keystore-is-weaker`
- `allow-ownership-call`
- `allow-proof-key-from-passphrase`
- `allow-proof-key-sign`
- `allow-proof-key-release`
- `allow-id-key-from-phrase`
- `allow-id-key-unlock`
- `allow-id-key-info`
- `allow-id-key-release`
- `allow-id-account-signer`
- `allow-wallet-lock`
- `allow-id-link-open`
- `allow-id-link-close`
- `allow-id-pending-nonce`
- `allow-id-draft-transfer`
- `allow-id-draft-asset-transfer`
- `allow-id-draft-asset-create`
- `allow-id-draft-asset-metadata-update`
- `allow-id-draft-authority-propose`
- `allow-id-draft-authority-accept`
- `allow-id-draft-authority-cancel`
- `allow-id-draft-authority-renounce`
- `allow-id-draft-burn-asset`
- `allow-id-draft-asset-exit`
- `allow-id-draft-time-lock-transfer`
- `allow-id-draft-time-lock-claim`
- `allow-id-draft-htlc-lock`
- `allow-id-draft-htlc-claim`
- `allow-id-draft-htlc-refund`
- `allow-id-draft-swap`
- `allow-id-draft-second-key-register`
- `allow-id-draft-key-rotate`
- `allow-id-draft-multisig-register`
- `allow-id-draft-offer`
- `allow-id-offer-sign`
- `allow-id-offer-read`
- `allow-id-check-time-lock-minimum`
- `allow-id-check-htlc-expiry`
- `allow-id-check-offer-expiry`
- `allow-id-check-burn-minimum`
- `allow-id-htlc-secret-new`
- `allow-id-htlc-hash-lock`
- `allow-id-draft-burn`
- `allow-id-draft-vote`
- `allow-id-draft-name-register`
- `allow-id-draft-name-claim`
- `allow-id-draft-name-authorization`
- `allow-id-name-authorization-sign`
- `allow-id-draft-sign`
- `allow-id-draft-release`
- `allow-id-signed-submit`
- `allow-id-signed-release`
- `allow-id-amount-parse`
- `allow-id-amount-format`

## Permission Table

<table>
<tr>
<th>Identifier</th>
<th>Description</th>
</tr>


<tr>
<td>

`iceroot:allow-id-account-signer`

</td>
<td>

Enables the id_account_signer command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-account-signer`

</td>
<td>

Denies the id_account_signer command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-amount-format`

</td>
<td>

Enables the id_amount_format command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-amount-format`

</td>
<td>

Denies the id_amount_format command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-amount-parse`

</td>
<td>

Enables the id_amount_parse command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-amount-parse`

</td>
<td>

Denies the id_amount_parse command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-check-burn-minimum`

</td>
<td>

Enables the id_check_burn_minimum command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-check-burn-minimum`

</td>
<td>

Denies the id_check_burn_minimum command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-check-htlc-expiry`

</td>
<td>

Enables the id_check_htlc_expiry command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-check-htlc-expiry`

</td>
<td>

Denies the id_check_htlc_expiry command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-check-offer-expiry`

</td>
<td>

Enables the id_check_offer_expiry command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-check-offer-expiry`

</td>
<td>

Denies the id_check_offer_expiry command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-check-time-lock-minimum`

</td>
<td>

Enables the id_check_time_lock_minimum command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-check-time-lock-minimum`

</td>
<td>

Denies the id_check_time_lock_minimum command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-asset-create`

</td>
<td>

Enables the id_draft_asset_create command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-asset-create`

</td>
<td>

Denies the id_draft_asset_create command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-asset-exit`

</td>
<td>

Enables the id_draft_asset_exit command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-asset-exit`

</td>
<td>

Denies the id_draft_asset_exit command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-asset-metadata-update`

</td>
<td>

Enables the id_draft_asset_metadata_update command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-asset-metadata-update`

</td>
<td>

Denies the id_draft_asset_metadata_update command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-asset-transfer`

</td>
<td>

Enables the id_draft_asset_transfer command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-asset-transfer`

</td>
<td>

Denies the id_draft_asset_transfer command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-authority-accept`

</td>
<td>

Enables the id_draft_authority_accept command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-authority-accept`

</td>
<td>

Denies the id_draft_authority_accept command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-authority-cancel`

</td>
<td>

Enables the id_draft_authority_cancel command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-authority-cancel`

</td>
<td>

Denies the id_draft_authority_cancel command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-authority-propose`

</td>
<td>

Enables the id_draft_authority_propose command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-authority-propose`

</td>
<td>

Denies the id_draft_authority_propose command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-authority-renounce`

</td>
<td>

Enables the id_draft_authority_renounce command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-authority-renounce`

</td>
<td>

Denies the id_draft_authority_renounce command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-burn`

</td>
<td>

Enables the id_draft_burn command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-burn`

</td>
<td>

Denies the id_draft_burn command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-burn-asset`

</td>
<td>

Enables the id_draft_burn_asset command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-burn-asset`

</td>
<td>

Denies the id_draft_burn_asset command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-htlc-claim`

</td>
<td>

Enables the id_draft_htlc_claim command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-htlc-claim`

</td>
<td>

Denies the id_draft_htlc_claim command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-htlc-lock`

</td>
<td>

Enables the id_draft_htlc_lock command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-htlc-lock`

</td>
<td>

Denies the id_draft_htlc_lock command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-htlc-refund`

</td>
<td>

Enables the id_draft_htlc_refund command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-htlc-refund`

</td>
<td>

Denies the id_draft_htlc_refund command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-key-rotate`

</td>
<td>

Enables the id_draft_key_rotate command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-key-rotate`

</td>
<td>

Denies the id_draft_key_rotate command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-multisig-register`

</td>
<td>

Enables the id_draft_multisig_register command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-multisig-register`

</td>
<td>

Denies the id_draft_multisig_register command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-name-authorization`

</td>
<td>

Enables the id_draft_name_authorization command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-name-authorization`

</td>
<td>

Denies the id_draft_name_authorization command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-name-claim`

</td>
<td>

Enables the id_draft_name_claim command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-name-claim`

</td>
<td>

Denies the id_draft_name_claim command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-name-register`

</td>
<td>

Enables the id_draft_name_register command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-name-register`

</td>
<td>

Denies the id_draft_name_register command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-offer`

</td>
<td>

Enables the id_draft_offer command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-offer`

</td>
<td>

Denies the id_draft_offer command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-release`

</td>
<td>

Enables the id_draft_release command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-release`

</td>
<td>

Denies the id_draft_release command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-second-key-register`

</td>
<td>

Enables the id_draft_second_key_register command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-second-key-register`

</td>
<td>

Denies the id_draft_second_key_register command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-share-declare`

</td>
<td>

Enables the id_draft_share_declare command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-share-declare`

</td>
<td>

Denies the id_draft_share_declare command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-sign`

</td>
<td>

Enables the id_draft_sign command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-sign`

</td>
<td>

Denies the id_draft_sign command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-swap`

</td>
<td>

Enables the id_draft_swap command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-swap`

</td>
<td>

Denies the id_draft_swap command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-time-lock-claim`

</td>
<td>

Enables the id_draft_time_lock_claim command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-time-lock-claim`

</td>
<td>

Denies the id_draft_time_lock_claim command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-time-lock-transfer`

</td>
<td>

Enables the id_draft_time_lock_transfer command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-time-lock-transfer`

</td>
<td>

Denies the id_draft_time_lock_transfer command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-transfer`

</td>
<td>

Enables the id_draft_transfer command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-transfer`

</td>
<td>

Denies the id_draft_transfer command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-validator-register`

</td>
<td>

Enables the id_draft_validator_register command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-validator-register`

</td>
<td>

Denies the id_draft_validator_register command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-validator-resign`

</td>
<td>

Enables the id_draft_validator_resign command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-validator-resign`

</td>
<td>

Denies the id_draft_validator_resign command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-validator-update`

</td>
<td>

Enables the id_draft_validator_update command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-validator-update`

</td>
<td>

Denies the id_draft_validator_update command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-draft-vote`

</td>
<td>

Enables the id_draft_vote command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-draft-vote`

</td>
<td>

Denies the id_draft_vote command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-htlc-hash-lock`

</td>
<td>

Enables the id_htlc_hash_lock command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-htlc-hash-lock`

</td>
<td>

Denies the id_htlc_hash_lock command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-htlc-secret-new`

</td>
<td>

Enables the id_htlc_secret_new command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-htlc-secret-new`

</td>
<td>

Denies the id_htlc_secret_new command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-key-from-phrase`

</td>
<td>

Enables the id_key_from_phrase command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-key-from-phrase`

</td>
<td>

Denies the id_key_from_phrase command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-key-info`

</td>
<td>

Enables the id_key_info command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-key-info`

</td>
<td>

Denies the id_key_info command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-key-release`

</td>
<td>

Enables the id_key_release command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-key-release`

</td>
<td>

Denies the id_key_release command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-key-unlock`

</td>
<td>

Enables the id_key_unlock command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-key-unlock`

</td>
<td>

Denies the id_key_unlock command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-link-close`

</td>
<td>

Enables the id_link_close command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-link-close`

</td>
<td>

Denies the id_link_close command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-link-open`

</td>
<td>

Enables the id_link_open command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-link-open`

</td>
<td>

Denies the id_link_open command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-name-authorization-sign`

</td>
<td>

Enables the id_name_authorization_sign command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-name-authorization-sign`

</td>
<td>

Denies the id_name_authorization_sign command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-offer-read`

</td>
<td>

Enables the id_offer_read command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-offer-read`

</td>
<td>

Denies the id_offer_read command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-offer-sign`

</td>
<td>

Enables the id_offer_sign command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-offer-sign`

</td>
<td>

Denies the id_offer_sign command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-pending-nonce`

</td>
<td>

Enables the id_pending_nonce command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-pending-nonce`

</td>
<td>

Denies the id_pending_nonce command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-signed-release`

</td>
<td>

Enables the id_signed_release command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-signed-release`

</td>
<td>

Denies the id_signed_release command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-id-signed-submit`

</td>
<td>

Enables the id_signed_submit command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-id-signed-submit`

</td>
<td>

Denies the id_signed_submit command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-keystore-armor`

</td>
<td>

Enables the keystore_armor command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-keystore-armor`

</td>
<td>

Denies the keystore_armor command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-keystore-change-password`

</td>
<td>

Enables the keystore_change_password command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-keystore-change-password`

</td>
<td>

Denies the keystore_change_password command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-keystore-check-params`

</td>
<td>

Enables the keystore_check_params command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-keystore-check-params`

</td>
<td>

Denies the keystore_check_params command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-keystore-dearmor`

</td>
<td>

Enables the keystore_dearmor command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-keystore-dearmor`

</td>
<td>

Denies the keystore_dearmor command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-keystore-decrypt`

</td>
<td>

Enables the keystore_decrypt command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-keystore-decrypt`

</td>
<td>

Denies the keystore_decrypt command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-keystore-encrypt`

</td>
<td>

Enables the keystore_encrypt command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-keystore-encrypt`

</td>
<td>

Denies the keystore_encrypt command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-keystore-inspect`

</td>
<td>

Enables the keystore_inspect command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-keystore-inspect`

</td>
<td>

Denies the keystore_inspect command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-keystore-is-weaker`

</td>
<td>

Enables the keystore_is_weaker command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-keystore-is-weaker`

</td>
<td>

Denies the keystore_is_weaker command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-keystore-reencrypt`

</td>
<td>

Enables the keystore_reencrypt command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-keystore-reencrypt`

</td>
<td>

Denies the keystore_reencrypt command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-ownership-call`

</td>
<td>

Enables the ownership_call command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-ownership-call`

</td>
<td>

Denies the ownership_call command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-phrase-check`

</td>
<td>

Enables the phrase_check command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-phrase-check`

</td>
<td>

Denies the phrase_check command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-phrase-generate`

</td>
<td>

Enables the phrase_generate command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-phrase-generate`

</td>
<td>

Denies the phrase_generate command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-profile-capabilities`

</td>
<td>

Enables the profile_capabilities command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-profile-capabilities`

</td>
<td>

Denies the profile_capabilities command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-proof-key-from-passphrase`

</td>
<td>

Enables the proof_key_from_passphrase command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-proof-key-from-passphrase`

</td>
<td>

Denies the proof_key_from_passphrase command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-proof-key-release`

</td>
<td>

Enables the proof_key_release command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-proof-key-release`

</td>
<td>

Denies the proof_key_release command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-proof-key-sign`

</td>
<td>

Enables the proof_key_sign command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-proof-key-sign`

</td>
<td>

Denies the proof_key_sign command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-version`

</td>
<td>

Enables the version command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-version`

</td>
<td>

Denies the version command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-vote-call`

</td>
<td>

Enables the vote_call command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-vote-call`

</td>
<td>

Denies the vote_call command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-wallet-export`

</td>
<td>

Enables the wallet_export command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-wallet-export`

</td>
<td>

Denies the wallet_export command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-wallet-lock`

</td>
<td>

Enables the wallet_lock command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-wallet-lock`

</td>
<td>

Denies the wallet_lock command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-wallet-phrase-discard`

</td>
<td>

Enables the wallet_phrase_discard command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-wallet-phrase-discard`

</td>
<td>

Denies the wallet_phrase_discard command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-wallet-phrase-new`

</td>
<td>

Enables the wallet_phrase_new command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-wallet-phrase-new`

</td>
<td>

Denies the wallet_phrase_new command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-wallet-phrase-words`

</td>
<td>

Enables the wallet_phrase_words command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-wallet-phrase-words`

</td>
<td>

Denies the wallet_phrase_words command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-wallet-restore`

</td>
<td>

Enables the wallet_restore command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-wallet-restore`

</td>
<td>

Denies the wallet_restore command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-wallet-reveal`

</td>
<td>

Enables the wallet_reveal command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-wallet-reveal`

</td>
<td>

Denies the wallet_reveal command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-wallet-seal-new`

</td>
<td>

Enables the wallet_seal_new command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-wallet-seal-new`

</td>
<td>

Denies the wallet_seal_new command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-wallet-seal-typed`

</td>
<td>

Enables the wallet_seal_typed command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-wallet-seal-typed`

</td>
<td>

Denies the wallet_seal_typed command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:allow-wallet-unlock`

</td>
<td>

Enables the wallet_unlock command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:deny-wallet-unlock`

</td>
<td>

Denies the wallet_unlock command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`iceroot:test-seams`

</td>
<td>

The commands of the plugin's test build (the feature `test-seams`), for the SDK's own tests: ownership proofs with fixed auxiliary randomness, keystores with given salts and nonces under lowered bounds, and the constants of the vote library and the keystore. A build without the feature has none of these commands, so this permission allows nothing there. Never grant it in an application.


</td>
</tr>
</table>
