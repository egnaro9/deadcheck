Bundles issued by the released deadcheck v0.1.0, unedited:

    certify --pack packs.flight_v1:FLIGHT_V1 --rubric examples.flight_rubric:{naive_v1,written_v2}
    certify --pack examples.flight_rubric:SPECIMENS --rubric examples.flight_rubric:overfire_v1 --allow-uncalibrated  (uncal_overfire_v1)

negzero_floor_2_3 was issued by v0.1.0 certify() with allow_uncalibrated. Its
claim.capability reads "earned -0%": coverage equals the floor, and the stored
floor 0.6667 rounds above the exact 2/3.

The directory holds exactly these four: naive_v1, written_v2,
uncal_overfire_v1 and negzero_floor_2_3. Every later deadcheck must keep
verifying them. Tests copy them before editing.
