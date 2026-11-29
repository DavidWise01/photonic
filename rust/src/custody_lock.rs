//! CC-002 cooperative Linux ownership fence. Never unlink the lock inode. .dlw
use std::{fs::{File,OpenOptions},io,path::Path,os::fd::AsRawFd};
extern "C"{fn flock(fd:i32,operation:i32)->i32;}
pub struct CustodyLock{_file:File}
impl CustodyLock{
 pub fn acquire(root:&Path)->io::Result<Self>{
 let file=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(root.join("custody.lock"))?;
 if !file.metadata()?.is_file(){return Err(io::Error::new(io::ErrorKind::InvalidData,"not regular file"))}
 // LOCK_EX | LOCK_NB. Kernel releases the lock when the final descriptor closes.
 if unsafe{flock(file.as_raw_fd(),2|4)}!=0{return Err(io::Error::last_os_error())}
 Ok(Self{_file:file})
 }
}
