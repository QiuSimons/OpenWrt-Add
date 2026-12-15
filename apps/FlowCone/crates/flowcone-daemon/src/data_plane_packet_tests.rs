use super::*;

#[test]
#[ignore = "requires root and disposable netns"]
fn marks_and_bypass_preserve_packet_ownership() {
    for family in [Family::V4, Family::V6] {
        let mut test = GameGc::new(family);
        test.packet(false, GAME_PORT);
        for index in [0, 1] {
            let mut cfg: GlobalConfig = array_get(&test.plane.bpf, "CONFIG", index);
            cfg.flowcone_mark = 0x0080_0000;
            cfg.bypass_mark_val = 0x100;
            cfg.bypass_mark_mask = 0xff00;
            array_set(&mut test.plane.bpf, "CONFIG", index, cfg);
        }
        for inbound in [false, true] {
            let input = test.packet_input(inbound, GAME_PORT);
            let program: &SchedClassifier = test
                .plane
                .bpf
                .program(if inbound {
                    "flowcone_tcx_ingress_a"
                } else {
                    "flowcone_tcx_egress_a"
                })
                .unwrap()
                .try_into()
                .unwrap();
            for mark in [0u32, 0x55, 0x100, 0x155, 0x200, 0x8000_0000] {
                // __sk_buff has an append-only ABI; mark is its third u32.
                let mut context = [0u8; 192];
                context[8..12].copy_from_slice(&mark.to_ne_bytes());
                let mut context_out = [0u8; 192];
                let mut output = vec![0; input.len() + 64];
                let result = program
                    .test_run(TestRunOptions {
                        data_in: Some(&input),
                        data_out: Some(&mut output),
                        ctx_in: Some(&context),
                        ctx_out: Some(&mut context_out),
                        ..Default::default()
                    })
                    .unwrap();
                assert_eq!(result.return_value as i32, -1);
                let bypass = mark & 0xff00 == 0x100;
                assert_eq!(output[..result.data_size_out as usize] == input, bypass);
                let out_mark = u32::from_ne_bytes(context_out[8..12].try_into().unwrap());
                assert_eq!(
                    out_mark,
                    mark | if inbound && !bypass { 0x0080_0000 } else { 0 }
                );
            }
        }
    }
}

#[test]
#[ignore = "requires root and disposable netns"]
fn protocol_path_cost_benchmark() {
    for family in [Family::V4, Family::V6] {
        let test = GameGc::new(family);
        test.packet(false, GAME_PORT);
        for inbound in [false, true] {
            let normal = test.packet_input(inbound, GAME_PORT);
            let proto = if family.number() == 4 { 23 } else { 20 };
            let udp = if family.number() == 4 { 34 } else { 54 };
            let mut tcp = normal.clone();
            tcp[proto] = 6;
            let mut dhcp = normal.clone();
            let dhcp_port = udp + if inbound { 2 } else { 0 };
            dhcp[dhcp_port..dhcp_port + 2]
                .copy_from_slice(&(if family.number() == 4 { 68u16 } else { 546 }).to_be_bytes());
            let mut arp = normal.clone();
            arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
            let quoted = udp_packet(
                family,
                if inbound {
                    family.public_ip()
                } else {
                    family.remote_ip()
                },
                if inbound {
                    family.remote_ip()
                } else {
                    family.internal_ip()
                },
                if inbound { PUBLIC_PORT } else { GAME_PORT },
                if inbound { GAME_PORT } else { INTERNAL_PORT },
            );
            let icmp = icmp_error_packet(
                family,
                if inbound {
                    family.remote_ip()
                } else {
                    family.internal_ip()
                },
                if inbound {
                    family.public_ip()
                } else {
                    family.remote_ip()
                },
                &quoted,
            );
            let first = udp_fragment(family, &normal, 0x1234, false);
            let tail = udp_fragment(family, &normal, 0x1234, true);
            test.run_input(inbound, &first);
            for (name, packet, translated) in [
                ("mapped-udp", &normal, true),
                ("tcp-bypass", &tcp, false),
                ("dhcp-bypass", &dhcp, false),
                ("arp-bypass", &arp, false),
                ("icmp-error", &icmp, true),
                ("fragment-first-hit", &first, true),
                ("fragment-tail-hit", &tail, true),
            ] {
                let (action, expected) = test.run_input(inbound, packet);
                assert_eq!(action, -1);
                assert_eq!(expected != *packet, translated, "{family:?} {name}");
                let program: &SchedClassifier = test
                    .plane
                    .bpf
                    .program(if inbound {
                        "flowcone_tcx_ingress_a"
                    } else {
                        "flowcone_tcx_egress_a"
                    })
                    .unwrap()
                    .try_into()
                    .unwrap();
                let mut output = vec![0; packet.len() + 64];
                let mut samples = Vec::with_capacity(512);
                for _ in 0..512 {
                    let result = program
                        .test_run(TestRunOptions {
                            data_in: Some(packet),
                            data_out: Some(&mut output),
                            repeat: 1,
                            ..Default::default()
                        })
                        .unwrap();
                    assert_eq!(result.return_value as i32, -1);
                    assert_eq!(&output[..result.data_size_out as usize], expected);
                    samples.push(result.duration.as_nanos());
                }
                samples.sort_unstable();
                eprintln!(
                    "PROTOCOL_PATH family={} inbound={inbound} path={name} n={} median_ns={} p90_ns={}",
                    family.number(),
                    samples.len(),
                    samples[256],
                    samples[460]
                );
            }
        }
    }
}
