//! S8-A-GRC against a real PostgreSQL (`FERRUM_GRC_TEST_DATABASE_URL`): the dashboard installs with Studio, the heat map is a matrix of
//! likelihood and impact, and each figure shows only to someone who may read those records. Written against `docs` S8-for-apps.md; not built yet.

use ferrum_kernel::tenant::NewTenant;
use ferrum_kernel::{Db, DbConfig, HookRegistry, Kernel, KernelSettings};
use ferrum_meta::Catalog;
use serde_json::{Value, json};

/// A card's figure as text (a count is a number in the card's value).
fn figure(v: &Value, i: &str) -> Option<String> {
    let w = &v["items"].as_array()?.iter().find(|x| x["i"] == i)?["widget"]["value"];
    Some(w.as_str().map_or_else(|| w.to_string(), String::from))
}

fn ids(v: &Value) -> Vec<String> {
    v["items"].as_array().unwrap().iter().map(|i| i["i"].as_str().unwrap().to_string()).collect()
}

#[test]
fn grc_heat_map_is_a_matrix_of_likelihood_and_impact() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().thread_stack_size(16 << 20).build().unwrap();
    rt.block_on(async { tokio::spawn(scenario()).await.unwrap() });
}

async fn scenario() {
    let url = std::env::var("FERRUM_GRC_TEST_DATABASE_URL").unwrap_or_else(|_| "postgres://ferrum:ferrum@localhost:5432/ferrum_grc_test".into());
    let db = Db::connect(DbConfig { url, max_connections: 16, ..Default::default() }).await.expect("connect");
    sqlx::raw_sql("drop schema if exists public cascade; create schema public;").execute(&db.pool).await.expect("reset");
    let mut packages = ferrum_domain::packages().expect("platform packages");
    packages.extend(ferrum_app_grc::packages().expect("app packages").into_iter().filter(|p| !p.manifest.depends.iter().any(|d| d == "itsm")));
    let studio_pkgs = ferrum_studio::packages().expect("studio packages");
    packages.extend(studio_pkgs.clone());
    let catalog = Catalog::from_packages(packages).expect("catalog: a bad studio item fails here, naming it");
    let mut hooks = HookRegistry::default();
    ferrum_domain::register(&mut hooks);
    ferrum_app_grc::register(&mut hooks);
    let studio: Vec<String> = studio_pkgs.iter().map(|p| p.name().to_string()).collect();
    hooks.app("studio", &studio, ferrum_studio::register).own("studio", &studio);
    let k = Kernel::boot(db, catalog, hooks, KernelSettings::default(), None).await.expect("boot");
    ferrum_domain::maintenance(&k).await.expect("partitions");
    let tenant = k
        .create_tenant(NewTenant {
            slug: "board".into(),
            name: "Board Co".into(),
            admin_email: "admin@board.test".into(),
            admin_password: "Correct-Horse-9".into(),
            admin_name: None,
            packages: vec!["grc".into(), "studio".into()],
            settings: Some(json!({"timezone": "UTC"})),
        })
        .await
        .expect("tenant");
    let session = k.login("board", "admin@board.test", "Correct-Horse-9").await.expect("login");
    let admin = k.load_ctx(tenant, session.user, Some(session.token_version), "it".into()).await.expect("ctx");
    let user = |email: &'static str, roles: &'static [&'static str]| {
        let (k, admin) = (k.clone(), admin.clone());
        async move {
            let roles: Vec<String> = roles.iter().map(|r| r.to_string()).collect();
            let id = k.create_user(&admin, email, email, Some("Correct-Horse-9"), &roles, false).await.expect("user");
            let s = k.login("board", email, "Correct-Horse-9").await.expect("login");
            k.load_ctx(tenant, id, Some(s.token_version), "it".into()).await.expect("ctx")
        }
    };
    let rm = user("rm@board.test", &["Risk Manager", "Studio User"]).await;
    let ra = user("ra@board.test", &["Risk Approver", "Studio User"]).await;
    let reader = user("pat@board.test", &["Policy Reader", "Studio User"]).await;

    let mine = ferrum_studio::builder::list(&k, &admin, "Dashboard", None, None, Some("grc")).await.expect("list");
    assert_eq!(mine["rows"].as_array().map(|r| r.len()), Some(1), "one shipped dashboard: {mine}");
    let id = mine["rows"][0]["id"].as_str().unwrap().parse().unwrap();

    for (title, l, i) in [("Flood", 3, 4), ("Fire", 3, 4), ("Spill", 1, 1)] {
        let doc = json!({"title": title, "owner": "cfo@board.test", "inherent_likelihood": l, "inherent_impact": i, "current_likelihood": l, "current_impact": i, "residual_likelihood": l, "residual_impact": i});
        k.insert(&rm, "Risk", doc.as_object().cloned().unwrap()).await.expect("risk");
    }

    // The manager sees every widget; the heat map counts two risks in one cell of the matrix.
    let all = ferrum_studio::builder::dashboard_read(&k, &rm, id, &serde_json::Map::new(), false).await.expect("manager opens it");
    assert_eq!(ids(&all).len(), 8);
    let heat = all["items"].as_array().unwrap().iter().find(|i| i["i"] == "heat").unwrap();
    assert!(heat["widget"].to_string().contains('2'), "two risks at likelihood 3, impact 4: {heat}");
    // Exact figures: Flood and Fire (score 12) are High, Spill (score 1) is Low; no finding is overdue.
    assert_eq!((figure(&all, "high"), figure(&all, "overdue")), (Some("2".into()), Some("0".into())), "{all}");

    // The approver reads risks and controls, not findings: those two figures are left out, never a zero.
    let some = ferrum_studio::builder::dashboard_read(&k, &ra, id, &serde_json::Map::new(), false).await.expect("approver opens it");
    let got = ids(&some);
    assert!(got.contains(&"heat".to_string()) && !got.contains(&"overdue".to_string()) && !got.contains(&"findings".to_string()), "{got:?}");
    assert_eq!(figure(&some, "high"), Some("2".into()), "the approver counts the same two high risks: {some}");

    // Someone the dashboard is not shared with does not find it at all.
    let none = ferrum_studio::builder::dashboard_read(&k, &reader, id, &serde_json::Map::new(), false).await;
    assert!(none.is_err() && format!("{none:?}").contains("NotFound"), "{none:?}");
}
