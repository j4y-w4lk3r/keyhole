import {Layout, Rect, Txt, makeScene2D} from '@motion-canvas/2d';
import {createRef, waitFor} from '@motion-canvas/core';
import {beats} from '../beats';

const font = 'JetBrainsMono Nerd Font';
const ink = '#e8e8e8';
const quiet = '#9a9a9a';
const active = '#3d6fbf';
const card = '#1e1e1e';

export default makeScene2D(function* (view) {
  const phase = createRef<Txt>();
  const icon = createRef<Txt>();
  const title = createRef<Txt>();
  const sentence = createRef<Txt>();
  const file = createRef<Txt>();
  const rows = [0, 1, 2, 3, 4, 5].map(() => ({
    box: createRef<Rect>(),
    n: createRef<Txt>(),
    text: createRef<Txt>(),
  }));

  view.fill('#141414');
  view.add(
    <Layout layout direction={'row'} gap={64} alignItems={'center'} padding={72}>
      <Layout layout direction={'column'} gap={28} width={760}>
        <Txt ref={phase} fontFamily={font} fontSize={22} fill={active} />
        <Txt ref={icon} fontFamily={font} fontSize={92} fill={active} />
        <Txt ref={title} fontFamily={font} fontSize={48} fill={ink} />
        <Txt
          ref={sentence}
          fontFamily={font}
          fontSize={28}
          fill={'#d0d0d0'}
          width={740}
          textWrap
        />
      </Layout>
      <Rect
        layout
        direction={'column'}
        gap={10}
        width={980}
        padding={36}
        radius={12}
        fill={card}
        stroke={'#3a3a3a'}
        lineWidth={2}
      >
        <Txt ref={file} fontFamily={font} fontSize={22} fill={quiet} />
        {rows.map(row => (
          <Rect
            ref={row.box}
            layout
            direction={'row'}
            gap={16}
            alignItems={'center'}
            width={900}
            height={48}
            padding={[0, 12]}
            radius={6}
          >
            <Txt ref={row.n} fontFamily={font} fontSize={16} fill={quiet} width={48} />
            <Txt ref={row.text} fontFamily={font} fontSize={16} fill={ink} />
          </Rect>
        ))}
      </Rect>
    </Layout>,
  );

  for (const beat of beats) {
    phase().text(beat.phase);
    icon().text(beat.icon);
    title().text(beat.title);
    sentence().text(beat.say);
    file().text(beat.file);
    rows.forEach((row, index) => {
      const line = beat.lines[index];
      row.n().text(line ? line.n : '');
      row.text().text(line ? line.text : '');
      row.text().fill(line?.hot ? ink : quiet);
      row.box().fill(line?.hot ? '#243044' : 'rgba(0,0,0,0)');
    });
    yield* waitFor(beat.seconds);
  }
});
