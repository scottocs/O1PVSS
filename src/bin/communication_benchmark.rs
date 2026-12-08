//! Setup-inclusive payload accounting, with actual fresh PVSS lifecycle checks.
//! Counts compressed algebraic payloads, not transport/framing or consensus traffic.
use ark_bls12_381::{Fr, G1Projective as G};
use ark_serialize::CanonicalSerialize;
use ark_std::{test_rng, UniformRand};
use o1pvss::{
    pvss::{
        dhpvss::DHPVSS, elgamal_pvss::ElGamalPVSS, illusi::Illusi,
        silent_setup_pvss::SilentSetupPVSS,
    },
    transposed_pairing::OnlineBls12_381 as E,
    utils::precompute_lagrange_coefficients,
};

fn bytes(value: &impl CanonicalSerialize) -> usize {
    let mut encoded = Vec::new();
    value.serialize_compressed(&mut encoded).unwrap();
    assert_eq!(encoded.len(), value.compressed_size());
    encoded.len()
}
#[derive(Default)]
struct Payload {
    public: usize,
    private: usize,
    ceremony: usize,
    sharing: usize,
    reconstruction: usize,
}

impl Payload {
    fn emit(&self, name: &str, n: usize, committee: usize, runs: usize) {
        let slots = if name == "II" {
            (n + 1).next_power_of_two()
        } else {
            n
        };
        let committee = if name == "I" { committee } else { 0 };
        let setup = self.public + self.private + self.ceremony;
        let instance = self.sharing + self.reconstruction;
        println!(
            "{name},{n},{slots},{},{committee},{},{},{},{setup},{},{},{instance},{runs}",
            n / 2 + 1,
            self.public,
            self.private,
            self.ceremony,
            self.sharing,
            self.reconstruction
        );
    }
}

fn first(n: usize, committee: usize, runs: usize) -> Payload {
    let t = n / 2 + 1;
    let mut rng = test_rng();
    let (points, coefficients) = precompute_lagrange_coefficients::<Fr>(n);
    let (pp, keys) = ElGamalPVSS::<G>::setup_with_committee_size(
        128,
        t,
        n,
        committee,
        points,
        coefficients,
        &mut rng,
    )
    .unwrap();
    if n <= 8 {
        assert!(ElGamalPVSS::<G>::verify_setup(&pp, &pp.public_keys));
    }
    let commitments: usize = pp
        .audit
        .contributions
        .iter()
        .flat_map(|c| &c.commitments)
        .map(bytes)
        .sum();
    let registry: usize = pp.public_keys.iter().map(|pk| bytes(&pk.pk_i)).sum();
    let private = committee * n * bytes(&Fr::from(1u64));
    // Manuscript Feldman VSS also publishes each contributor's g^{share_ij}.
    // These are derivable from commitments and absent from the minimal code path.
    let feldman_encoded_shares = committee * n * bytes(&pp.generator);
    let public = commitments + registry + feldman_encoded_shares;
    let (mut sharing, mut reconstruction) = (0, 0);
    for _ in 0..runs {
        let s = Fr::rand(&mut rng);
        let (ct, proof) = ElGamalPVSS::<G>::share(s, &pp, &mut rng).unwrap();
        let accepted = ElGamalPVSS::<G>::verify_sharing(&ct, &proof, &pp).unwrap();
        let mut shares = Vec::new();
        let mut evidence = Vec::new();
        for (sk, pk) in keys.iter().take(t) {
            let (d, pi) = accepted.pre_recon(sk, &mut rng).unwrap();
            assert!(accepted.dec_vrf(d, &pi, pk));
            shares.push((sk.id, d));
            evidence.push(pi);
        }
        let recovered = accepted.reconstruct(&shares).unwrap();
        assert_eq!(recovered, pp.generator * s);
        let current = bytes(&ct) + bytes(&proof);
        let rec: usize = shares
            .iter()
            .zip(&evidence)
            .map(|((_, d), pi)| bytes(d) + bytes(pi))
            .sum();
        assert_eq!(current, 288);
        assert_eq!(rec, t * 208);
        sharing = current;
        reconstruction = rec;
    }
    Payload {
        public,
        private,
        sharing,
        reconstruction,
        ..Payload::default()
    }
}

fn second(n: usize, runs: usize) -> Payload {
    let t = n / 2 + 1;
    let slots = (n + 1).next_power_of_two();
    let mut rng = test_rng();
    let (pp, keys) = SilentSetupPVSS::<E>::setup_with_capacity(128, t, slots, n, &mut rng).unwrap();
    if n <= 8 {
        assert!(SilentSetupPVSS::<E>::verify_setup(&pp, &pp.public_keys));
    }
    // Public CRS and registration records are published once. Dummy keys,
    // aggregate keys and Lagrange bases are locally derivable, not retransmitted.
    let crs: usize = pp
        .powers_of_tau
        .powers_of_g
        .iter()
        .map(bytes)
        .sum::<usize>()
        + pp.powers_of_tau
            .powers_of_h
            .iter()
            .map(bytes)
            .sum::<usize>();
    let registry: usize = pp
        .public_keys
        .iter()
        .map(|pk| {
            bytes(&pk.bls_pk)
                + bytes(&pk.sk_li)
                + bytes(&pk.sk_li_minus0)
                + bytes(&pk.sk_li_x)
                + pk.sk_li_lj_z.iter().map(bytes).sum::<usize>()
        })
        .sum();
    let public = crs + registry + bytes(&pp.generator_t1);
    // The final CRS is already counted; include one ceremony update's evidence.
    let ceremony: usize = pp
        .ceremony_record
        .contributions
        .iter()
        .map(|c| bytes(&c.beta_g1) + bytes(&c.beta_g2) + bytes(&c.proof))
        .sum();
    let (mut sharing, mut reconstruction) = (0, 0);
    for _ in 0..runs {
        let s = Fr::rand(&mut rng);
        let (ct, proof) = SilentSetupPVSS::<E>::share(s, &pp, &mut rng).unwrap();
        let accepted = SilentSetupPVSS::<E>::verify_sharing(&ct, &proof, &pp).unwrap();
        let mut shares = Vec::new();
        for (sk, pk) in keys.iter().take(t) {
            let (d, pi) = accepted.pre_recon(sk, &mut rng).unwrap();
            assert!(pi.is_none());
            assert!(accepted.dec_vrf(d, &pi, pk));
            shares.push((sk.id, d));
        }
        let recovered = accepted.reconstruct(&shares).unwrap();
        assert_eq!(recovered, pp.generator_t1 * s);
        sharing = bytes(&ct) + bytes(&proof);
        reconstruction = shares.iter().map(|(_, d)| bytes(d)).sum();
        assert_eq!(sharing, 2464);
        assert_eq!(reconstruction, t * 48);
    }
    Payload {
        public,
        ceremony,
        sharing,
        reconstruction,
        ..Payload::default()
    }
}

fn baseline(n: usize, runs: usize) -> Payload {
    let t = n / 2 + 1;
    let mut rng = test_rng();
    let (_, coefficients) = precompute_lagrange_coefficients::<Fr>(n);
    let pp = DHPVSS::<G>::setup(128, t - 1, n, coefficients, &mut rng).unwrap();
    let dealer = DHPVSS::<G>::d_key_gen(&pp, &mut rng);
    let keys: Vec<_> = (0..n)
        .map(|i| DHPVSS::<G>::key_gen(&pp, i, &mut rng))
        .collect();
    assert!(keys
        .iter()
        .enumerate()
        .all(|(i, key)| DHPVSS::<G>::verify_key(&pp, i, &key.pk)));
    let public = bytes(&dealer.pk_d) + keys.iter().map(|key| bytes(&key.pk)).sum::<usize>();
    let (mut sharing, mut reconstruction) = (0, 0);
    for _ in 0..runs {
        let s = pp.generator * Fr::rand(&mut rng);
        let ct = DHPVSS::<G>::dist(&pp, &dealer.pk_d, &dealer.sk_d, &keys, s, &mut rng).unwrap();
        let accepted = DHPVSS::<G>::verify_sharing(&pp, &dealer.pk_d, &keys, &ct).unwrap();
        let mut shares = Vec::new();
        let mut evidence = Vec::new();
        for (i, key) in keys.iter().enumerate().take(t) {
            let (d, pi) = accepted.pre_recon(i, key, &mut rng).unwrap();
            assert!(accepted.dec_vrf(i, &d, &pi));
            shares.push((i, d));
            evidence.push(pi);
        }
        let recovered = DHPVSS::<G>::reconstruct(&pp, &shares);
        assert_eq!(recovered, s);
        sharing = ct.ciphertexts.iter().map(bytes).sum::<usize>() + bytes(&ct.proof);
        reconstruction = shares
            .iter()
            .zip(&evidence)
            .map(|((_, d), pi)| bytes(d) + bytes(pi))
            .sum();
        assert_eq!(sharing, n * 48 + 160);
        assert_eq!(reconstruction, t * 208);
    }
    Payload {
        public,
        sharing,
        reconstruction,
        ..Payload::default()
    }
}

fn illusi(n: usize, runs: usize) -> Payload {
    let t = n / 2 + 1;
    let mut rng = test_rng();
    let (pp, keys) = Illusi::setup::<G, _>(n, t, &mut rng).unwrap();
    let (mut public, mut sharing, mut reconstruction) = (0, 0, 0);
    for _ in 0..runs {
        let s = Fr::rand(&mut rng);
        let ct = Illusi::share(s, &pp, &mut rng);
        let accepted = Illusi::verify(&ct, &pp, &mut rng).unwrap();
        let mut shares = Vec::new();
        let mut partials = Vec::with_capacity(t);
        for key in keys.iter().take(t) {
            let share = accepted.pre_recon(key, &mut rng).unwrap();
            assert!(accepted.dec_vrf(&share));
            shares.push((share.id, share.value));
            partials.push(share);
        }
        let plan = pp
            .prepare_reconstruction(&shares.iter().map(|s| s.0).collect::<Vec<_>>())
            .unwrap();
        let recovered = accepted.reconstruct(&shares, &plan).unwrap();
        assert_eq!(recovered, pp.encode(s));
        // Parameters contain three public bases g,h,u and one group-element key per party.
        public = (n + 3) * bytes(&ct.commitments[0]);
        sharing = ct.commitments.iter().map(bytes).sum::<usize>()
            + ct.ciphertexts.iter().map(bytes).sum::<usize>()
            + ct.proofs.iter().map(bytes).sum::<usize>();
        reconstruction = partials
            .iter()
            .map(|share| bytes(&share.value) + bytes(&share.proof))
            .sum();
        assert_eq!(sharing, 288 * n + 48);
        assert_eq!(reconstruction, 144 * t);
    }
    Payload {
        public,
        sharing,
        reconstruction,
        ..Payload::default()
    }
}

fn main() {
    let mut sizes = Vec::new();
    let (mut runs, mut committee) = (11, 64);
    let mut schemes = String::from("dhpvss,I,II,illusi");
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--runs" => runs = args.next().unwrap().parse().unwrap(),
            "--committee" => committee = args.next().unwrap().parse().unwrap(),
            "--schemes" => schemes = args.next().unwrap(),
            "--help" => {
                println!("communication_benchmark [n ...] [--runs 11] [--committee 64] [--schemes dhpvss,I,II,illusi]\nDefaults: all four schemes; n=8,16,32,64,128,256.\nCounts compressed fields and checks complete lifecycles. Public setup audits run at n<=8; setup is a local fixture, not a distributed ceremony.");
                return;
            }
            _ => sizes.push(arg.parse::<usize>().expect("invalid party count")),
        }
    }
    assert!(runs > 0 && committee > 0);
    if sizes.is_empty() {
        sizes = vec![8, 16, 32, 64, 128, 256];
    }
    println!("scheme,n,slots,t,committee,setup_public_bytes,setup_private_bytes,ceremony_extra_bytes,setup_total_bytes,share_bytes,reconstruction_bytes,e2e_instance_bytes,checked_instances");
    for n in sizes {
        assert!(n >= 3);
        for scheme in schemes.split(',') {
            eprintln!("n={n}: {scheme} setup and {runs} fresh lifecycles");
            let (name, payload) = match scheme {
                "dhpvss" => ("DHPVSS", baseline(n, runs)),
                "I" => ("I", first(n, committee, runs)),
                "II" => ("II", second(n, runs)),
                "illusi" => ("Illusi", illusi(n, runs)),
                _ => panic!("unknown scheme: {scheme}"),
            };
            payload.emit(name, n, committee, runs);
        }
    }
}
