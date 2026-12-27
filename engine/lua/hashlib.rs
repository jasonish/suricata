//! One-shot and incremental digests use the engine's existing hash libraries.
use mlua::{Lua, Result, Table, UserData, UserDataMethods};

pub(super) struct Enabled(pub bool);

fn check(lua: &Lua) -> Result<()> {
    if lua.app_data_ref::<Enabled>().is_some_and(|v| !v.0) {
        return Err(mlua::Error::runtime("hashing is disabled"))
    }
    Ok(())
}

macro_rules! algorithm {
    ($context:ident, $hash:ty, $digest:path, $name:literal) => {
        struct $context(Option<$hash>);

        impl UserData for $context {
            fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
                use $digest;
                methods.add_method_mut("update", |_, context, data: mlua::String| {
                    let hasher = context.0.as_mut()
                        .ok_or_else(|| mlua::Error::runtime(concat!("invalid ", $name, " hash context")))?;
                    hasher.update(data.as_bytes());
                    Ok(())
                });
                for (method, hex) in [("finalize", false), ("finalize_to_hex", true)] {
                    methods.add_method_mut(method, move |lua, context, ()| {
                        let hasher = context.0.take()
                            .ok_or_else(|| mlua::Error::runtime(concat!("invalid ", $name, " hash context")))?;
                        let output = hasher.finalize();
                        if hex { lua.create_string(hex::encode(output)) } else { lua.create_string(output) }
                    });
                }
            }
        }

        impl $context {
            fn install(lua: &Lua, exports: &Table) -> Result<()> {
                use $digest;
                exports.set($name, lua.create_function(|lua, ()| {
                    check(lua)?;
                    Ok(Self(Some(<$hash>::new())))
                })?)?;
                for (suffix, hex) in [("_digest", false), ("_hexdigest", true)] {
                    exports.set(format!("{}{}", $name, suffix), lua.create_function(move |lua, data: mlua::String| {
                        check(lua)?;
                        let output = <$hash>::digest(data.as_bytes());
                        if hex { lua.create_string(hex::encode(output)) } else { lua.create_string(output) }
                    })?)?;
                }
                Ok(())
            }
        }
    }
}

algorithm!(Sha256, sha2::Sha256, sha2::Digest, "sha256");
algorithm!(Sha1, sha1::Sha1, sha1::Digest, "sha1");
algorithm!(Md5, md5::Md5, md5::Digest, "md5");

pub(super) fn install(lua: &Lua, exports: &Table) -> Result<()> {
    Sha256::install(lua, exports)?;
    Sha1::install(lua, exports)?;
    Md5::install(lua, exports)
}

#[test]
fn documented_digest_functions() {
    let lua = Lua::new();
    let exports = lua.create_table().unwrap();
    install(&lua, &exports).unwrap();
    let guide = include_str!("../../doc/userguide/lua/libs/hashlib.rst");
    assert!(!guide.contains("_hex_digest"));
    let mut names = 0;
    for line in guide.lines().filter(|line| line.contains("_hexdigest")) {
        let name = line.trim_start_matches('`').split_once('(').unwrap().0;
        let function: mlua::Function = exports.get(name).unwrap();
        let digest: String = function.call("test").unwrap();
        assert!(!digest.is_empty() && digest.bytes().all(|c| c.is_ascii_hexdigit()));
        names += 1;
    }
    assert_eq!(names, 3);
}
