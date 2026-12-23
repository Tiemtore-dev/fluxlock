use super::*;

#[tokio::test]
async fn immutable_folder_retries_without_overwriting_and_detects_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let local = tempfile::tempdir().unwrap();
    let source = local.path().join("encrypted");
    std::fs::write(&source, b"synthetic ciphertext").unwrap();
    let name = archive_name(&source).unwrap();
    let folder = Folder::open(dir.path().canonicalize().unwrap()).unwrap();
    folder.publish(source.clone(), name.clone()).await.unwrap();
    folder.publish(source.clone(), name.clone()).await.unwrap();
    assert_eq!(folder.list().await.unwrap(), BTreeSet::from([name.clone()]));
    let destination = dir.path().join(&name);
    std::fs::write(&destination, b"altered ciphertext").unwrap();
    assert!(folder.publish(source.clone(), name.clone()).await.is_err());
    assert_eq!(std::fs::read(destination).unwrap(), b"altered ciphertext");
    assert!(folder
        .publish(source, "../outside.svbackup".into())
        .await
        .is_err());
}
