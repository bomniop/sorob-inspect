#![no_std]

use soroban_sdk::{contract, contractevent, contractimpl, contracttype, Env};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    pub fee: u32,
    pub enabled: bool,
}

#[contractevent(data_format = "map", topics = ["quoted"])]
pub struct Quoted {
    #[topic]
    pub id: u64,
    pub amount: i128,
}

#[contract]
pub struct UpgradeDemo;

#[contractimpl]
impl UpgradeDemo {
    pub fn quote(env: Env, amount: u64, config: Config) -> Config {
        Quoted { id: 1, amount: amount as i128 }.publish(&env);
        config
    }
}
