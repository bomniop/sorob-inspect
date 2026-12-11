#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Bytes, BytesN, Env,
    MuxedAddress,
};

mod a {
    use soroban_sdk::contracttype;

    #[contracttype]
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct State {
        pub count: u32,
    }
}

mod b {
    use soroban_sdk::contracttype;

    #[contracttype]
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct State {
        pub enabled: bool,
    }
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Status {
    Pending,
    Active(u32),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    pub status: Status,
    pub count: u32,
    pub enabled: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct P30LongTypeAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA {
    pub value: u32,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum P30Error {
    Invalid = 1,
}

#[contractevent(data_format = "map", topics = ["p30_event"])]
pub struct P30LongEventAAAAAAAAAAAAAAAAAAAAA {
    #[topic]
    pub id: u64,
    pub value: u32,
}

#[contract]
pub struct P30;

#[contractimpl]
impl P30 {
    pub fn inspect(
        env: Env,
        a: a::State,
        b: b::State,
        long: P30LongTypeAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA,
        _muxed: MuxedAddress,
    ) -> Result<Config, P30Error> {
        if long.value == 0 {
            return Err(P30Error::Invalid);
        }
        P30LongEventAAAAAAAAAAAAAAAAAAAAA {
            id: long.value as u64,
            value: a.count,
        }
        .publish(&env);
        Ok(Config {
            status: Status::Active(long.value),
            count: a.count,
            enabled: b.enabled,
        })
    }

    pub fn verify44(
        env: Env,
        public_key: BytesN<1312>,
        message: Bytes,
        signature: BytesN<2420>,
        context: Bytes,
    ) {
        env.crypto()
            .ml_dsa_44_verify(&public_key, &message, &signature, &context);
    }

    pub fn verify65(
        env: Env,
        public_key: BytesN<1952>,
        message: Bytes,
        signature: BytesN<3309>,
        context: Bytes,
    ) {
        env.crypto()
            .ml_dsa_65_verify(&public_key, &message, &signature, &context);
    }

    pub fn verify87(
        env: Env,
        public_key: BytesN<2592>,
        message: Bytes,
        signature: BytesN<4627>,
        context: Bytes,
    ) {
        env.crypto()
            .ml_dsa_87_verify(&public_key, &message, &signature, &context);
    }
}
