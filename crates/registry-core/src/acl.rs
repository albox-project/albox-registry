use crate::decl::Property;
pub fn may_read(caller: &str, p: &Property) -> bool {
    caller == albox_ipc::broker::ROOT_ID
        || p.read == "public"
        || p.read_access.iter().any(|x| x == caller)
}
pub fn may_write(caller: &str, p: &Property) -> bool {
    caller == albox_ipc::broker::ROOT_ID || p.write.iter().any(|x| x == caller)
}
