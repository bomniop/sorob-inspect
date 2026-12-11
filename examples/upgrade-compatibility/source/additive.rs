#![no_std]

use soroban_sdk::{contract, contractevent, contractimpl, contracttype, Env, Symbol};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    pub fee: u32,
    pub enabled: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Extra {
    pub label: Symbol,
}

#[contractevent(data_format = "map", topics = ["quoted"])]
pub struct Quoted {
    #[topic]
    pub id: u64,
    pub amount: i128,
}

#[contractevent(data_format = "map", topics = ["described"])]
pub struct Described {
    #[topic]
    pub id: u64,
    pub label: Symbol,
}

#[contract]
pub struct UpgradeDemo;

#[contractimpl]
impl UpgradeDemo {
    pub fn quote(env: Env, amount: i128, config: Config) -> Config {
        Quoted { id: 1, amount }.publish(&env);
        config
    }

    pub fn describe(env: Env, extra: Extra) -> Extra {
        Described {
            id: 2,
            label: extra.label.clone(),
        }
        .publish(&env);
        extra
    }
}
