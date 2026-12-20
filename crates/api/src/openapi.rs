use utoipa::OpenApi;

use crate::routes::wallets::{CreateWalletRequest, WalletResponse};

#[derive(OpenApi)]
#[openapi(
    paths(
        crate::routes::wallets::list_wallets,
        crate::routes::wallets::get_wallet,
        crate::routes::wallets::create_wallet,
    ),
    components(schemas(WalletResponse, CreateWalletRequest))
)]
pub struct ApiDoc;
